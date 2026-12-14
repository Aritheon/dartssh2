// Builds native/helix_ssh_crypto with native_toolchain_rust (Helix spec §5.7).
//
// INTERNAL API, on purpose (orchestrator D1, R4): RustBuilder.run invokes
// `rustup show active-toolchain` with the hook's inherited environment, and its
// extraCargoEnvironmentVariables reach only `cargo build`. So this wires
// RustBuildRunner exactly as RustBuilder.run 1.1.2 does, but with a
// ProcessRunner that adds rustToolchainEnv() and appleDeploymentEnv() to
// EVERY rustup call (`rustup run ... cargo build` passes them to cc and rustc). It imports
// package:native_toolchain_rust/src/{build_runner,process_runner,
// config_mapping (CodeConfig.targetTriple, for requireRustTarget),
// crate_resolver,toml_parsing,build_environment,crate_info_validator,
// dependency_discoverer}.dart; native_toolchain_rust is pinned exactly
// (pubspec: 1.1.2), and if a bump moves or changes any of them this file stops
// compiling, so the hook fails loudly instead of silently losing the env.
// ignore_for_file: implementation_imports, invalid_use_of_internal_member

import 'dart:ffi' show Abi;
import 'dart:io';

import 'package:code_assets/code_assets.dart';
import 'package:hooks/hooks.dart';
import 'package:logging/logging.dart';
import 'package:native_toolchain_rust/native_toolchain_rust.dart';
import 'package:native_toolchain_rust/src/build_environment.dart';
import 'package:native_toolchain_rust/src/build_runner.dart';
import 'package:native_toolchain_rust/src/config_mapping.dart';
import 'package:native_toolchain_rust/src/crate_info_validator.dart';
import 'package:native_toolchain_rust/src/crate_resolver.dart';
import 'package:native_toolchain_rust/src/dependency_discoverer.dart';
import 'package:native_toolchain_rust/src/process_runner.dart';
import 'package:native_toolchain_rust/src/toml_parsing.dart';

import 'rust_toolchain_env.dart';

const _crate = 'native/helix_ssh_crypto';

// The test-vectors feature is never enabled here (CONTRACT §7). --locked: a
// Cargo.toml changed without its Cargo.lock fails instead of re-resolving.
const helixRustBuilder = RustBuilder(
  assetName: 'src/crypto/hsc_ffi.dart',
  cratePath: _crate,
  extraCargoBuildArgs: ['--locked'],
);

void main(List<String> args) async {
  await build(args, (input, output) async {
    // Before rustup is looked up: a build without code assets needs none.
    if (!input.config.buildCodeAssets) return;
    final crateDir = input.packageRoot.resolve('$_crate/').toFilePath();
    final channel = pinnedChannel(
      File('${crateDir}rust-toolchain.toml').readAsStringSync(),
    );
    final hostTriple = hostTripleFor(Abi.current().toString());
    bool dirExists(String p) => Directory(p).existsSync();
    final env = rustToolchainEnv(
      pathVar: Platform.environment['PATH'] ?? '',
      home: Platform.environment[Platform.isWindows ? 'USERPROFILE' : 'HOME'],
      channel: channel,
      hostTriple: hostTriple,
      crateDir: crateDir,
      fileExists: (p) => File(p).existsSync(),
      dirExists: dirExists,
      resolveLinks: (p) => File(p).resolveSymbolicLinksSync(),
    );
    // Q1: before anything else invokes rustup. cwd is the rustup home, not
    // the crate, so even an old rustup has no toolchain file to act on here.
    final rustup =
        '${env['CARGO_HOME']}${Platform.pathSeparator}bin'
        '${Platform.pathSeparator}rustup${Platform.isWindows ? '.exe' : ''}';
    final version = Process.runSync(
      rustup,
      ['--version'],
      workingDirectory: env['RUSTUP_HOME'],
      environment: env,
    );
    checkRustupVersion('${version.stdout}');
    final code = input.config.code;
    requireRustTarget(
      rustupHome: env['RUSTUP_HOME']!,
      channel: channel,
      hostTriple: hostTriple,
      targetTriple: code.targetTriple,
      dirExists: dirExists,
    );
    final os = code.targetOS;
    env.addAll(
      appleDeploymentEnv(
        targetOS: os.name,
        macOSTargetVersion: os == OS.macOS
            ? _majorMinor(code.macOS.deploymentVersion)
            : null,
        iOSTargetVersion: os == OS.iOS
            ? _majorMinor(code.iOS.deploymentVersion)
            : null,
      ),
    );

    final logger = Logger.detached('helix_ssh_crypto')
      ..level = Level.CONFIG
      ..onRecord.listen(
        (r) => (r.level >= Level.WARNING ? stderr : stdout).writeln(
          '$r${r.error == null ? '' : '\n${r.error}'}',
        ),
      );
    final tomlFactory = TomlDocumentWrapperFactory(logger);
    await RustBuildRunner(
      config: helixRustBuilder,
      logger: logger,
      processRunner: _EnvProcessRunner(ProcessRunner(logger), env),
      crateDirectoryResolver: const CrateDirectoryResolver(),
      buildEnvironmentFactory: const BuildEnvironmentFactory(),
      crateInfoValidator: CrateInfoValidator(
        toolchainTomlParser: ToolchainTomlParser(logger, tomlFactory),
        cargoManifestParser: CargoManifestParser(logger, tomlFactory),
      ),
      dependencyDiscoverer: DependencyDiscoverer(logger),
    ).run(input: input, output: output, assetRouting: const [ToAppBundle()]);
  });
}

String _majorMinor(AppleVersion v) => '${v.major}.${v.minor}';

/// Adds [env] to every process the runner starts (rustup show, rustup run).
class _EnvProcessRunner implements ProcessRunner {
  _EnvProcessRunner(this._inner, this._env);
  final ProcessRunner _inner;
  final Map<String, String> _env;

  @override
  Logger get logger => _inner.logger;

  @override
  Future<String> invoke(
    String executable,
    List<String> arguments, {
    String? workingDirectory,
    Map<String, String>? environment,
  }) => _inner.invoke(
    executable,
    arguments,
    workingDirectory: workingDirectory,
    environment: {...?environment, ..._env},
  );
}
