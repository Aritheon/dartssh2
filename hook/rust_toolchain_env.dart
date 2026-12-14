// Finds the pinned Rust toolchain for the build hook (Helix spec §5.7, R3).
//
// The hook runner passes only an allowlist of variables (HOME, PATH, ...), so
// RUSTUP_HOME and CARGO_HOME never reach the hook. Under a scratch HOME, rustup
// would then auto-install the toolchain named in rust-toolchain.toml into
// $HOME/.rustup. This derives both homes from the rustup executable itself (the
// standard rustup-init layout: <root>/.cargo/bin/rustup next to <root>/.rustup)
// and always adds RUSTUP_AUTO_INSTALL=0, so rustup refuses instead of fetching.

/// The variables to add to every rustup invocation. Throws [StateError] when
/// rustup or the pinned toolchain is missing; it never installs anything.
Map<String, String> rustToolchainEnv({
  required String pathVar,
  required String? home,
  required String channel,
  required String hostTriple,
  required String crateDir,
  required bool Function(String path) fileExists,
  required bool Function(String path) dirExists,
  required String Function(String path) resolveLinks,
}) {
  final windows = hostTriple.contains('windows');
  final exe = windows ? 'rustup.exe' : 'rustup';
  final sep = windows ? r'\' : '/';
  final candidates = [
    for (final dir in pathVar.split(windows ? ';' : ':'))
      if (dir.isNotEmpty) '$dir$sep$exe',
    // rustup-init --no-modify-path leaves ~/.cargo/bin off the owner's PATH.
    if (home != null) '$home$sep.cargo${sep}bin$sep$exe',
  ];
  final found = candidates.where(fileExists).firstOrNull;
  if (found == null) {
    throw StateError(
      'helix_ssh_crypto: rustup not found on PATH or in \$HOME/.cargo/bin. '
      'Install it from https://rustup.rs (rustup-init --no-modify-path).',
    );
  }
  final rustup = resolveLinks(found);
  if (!rustup.endsWith('$sep.cargo${sep}bin$sep$exe')) {
    throw StateError(
      'helix_ssh_crypto: rustup at $found (resolves to $rustup) is not a '
      'rustup-init install (<root>/.cargo/bin/rustup, e.g. it is Homebrew\'s), '
      'so the hook cannot locate its toolchains. Install rustup with '
      'rustup-init from https://rustup.rs and put ~/.cargo/bin first on PATH.',
    );
  }
  final cargoHome = _parent(_parent(rustup, sep), sep); // <root>/.cargo
  final rustupHome = '${_parent(cargoHome, sep)}$sep.rustup';
  final toolchain = '$rustupHome${sep}toolchains$sep$channel-$hostTriple';
  if (!dirExists(toolchain)) {
    throw StateError(
      'helix_ssh_crypto: the pinned Rust toolchain $channel is missing '
      '($toolchain). The build will not install it. Install it with: '
      'cd $crateDir && rustup toolchain install',
    );
  }
  return {
    'RUSTUP_HOME': rustupHome,
    'CARGO_HOME': cargoHome,
    'RUSTUP_AUTO_INSTALL': '0',
  };
}

/// Throws [StateError] unless [targetTriple]'s standard library is installed
/// in the pinned toolchain. rustup older than 1.28 ignores
/// RUSTUP_AUTO_INSTALL=0 and would fetch a missing target; this refuses first.
void requireRustTarget({
  required String rustupHome,
  required String channel,
  required String hostTriple,
  required String targetTriple,
  required bool Function(String path) dirExists,
}) {
  final sep = hostTriple.contains('windows') ? r'\' : '/';
  final dir = [
    rustupHome,
    'toolchains',
    '$channel-$hostTriple',
    'lib',
    'rustlib',
    targetTriple,
  ].join(sep);
  if (!dirExists(dir)) {
    throw StateError(
      'helix_ssh_crypto: the Rust target $targetTriple is missing from '
      'toolchain $channel ($dir). The build will not install it. Install it '
      'with: rustup target add $targetTriple --toolchain $channel',
    );
  }
}

/// Throws [StateError] unless `rustup --version` stdout ([versionOutput])
/// names rustup 1.28.0 or newer: older rustup ignores RUSTUP_AUTO_INSTALL=0
/// and would download a missing toolchain or component.
void checkRustupVersion(String versionOutput) {
  final m = RegExp(
    r'^rustup (\d+)\.(\d+)\.(\d+)',
    multiLine: true,
  ).firstMatch(versionOutput);
  final found = m == null
      ? null
      : [for (var i = 1; i <= 3; i++) int.parse(m.group(i)!)];
  // >= 1.28.0: the minimum's patch is 0, so major and minor decide.
  final ok =
      found != null && (found[0] > 1 || (found[0] == 1 && found[1] >= 28));
  if (!ok) {
    throw StateError(
      'helix_ssh_crypto: rustup ${found?.join('.') ?? 'of unknown version '
              '("${versionOutput.trim()}")'} does not meet the 1.28.0 minimum: '
      'older rustup ignores RUSTUP_AUTO_INSTALL=0 and could download '
      'toolchains during the build. Update it with: rustup self update',
    );
  }
}

String _parent(String path, String sep) =>
    path.substring(0, path.lastIndexOf(sep));

/// The `channel` of a rust-toolchain.toml.
String pinnedChannel(String toml) {
  final m = RegExp(
    r'^\s*channel\s*=\s*"([^"]+)"',
    multiLine: true,
  ).firstMatch(toml);
  if (m == null) throw StateError('rust-toolchain.toml has no channel');
  return m.group(1)!;
}

/// rustup's host triple for a `dart:ffi` `Abi.current().toString()`.
String hostTripleFor(String abi) => switch (abi) {
  'macos_arm64' => 'aarch64-apple-darwin',
  'macos_x64' => 'x86_64-apple-darwin',
  'windows_x64' => 'x86_64-pc-windows-msvc',
  'windows_arm64' => 'aarch64-pc-windows-msvc',
  'linux_x64' => 'x86_64-unknown-linux-gnu',
  'linux_arm64' => 'aarch64-unknown-linux-gnu',
  _ => throw StateError('helix_ssh_crypto: no rustup host for $abi'),
};

/// The Apple deployment target for cc and rustc. The hook runner strips the
/// environment and native_toolchain_rust 1.1.2 does not set it, so without it
/// cc builds C objects for the SDK version while rustc links for iOS 10.0 and
/// the link fails on `___chkstk_darwin`. [targetOS] is a code_assets `OS.name`.
/// Versions are `major.minor` (code_assets' deploymentVersion).
Map<String, String> appleDeploymentEnv({
  required String targetOS,
  String? macOSTargetVersion,
  String? iOSTargetVersion,
}) {
  final (key, version) = switch (targetOS) {
    'macos' => ('MACOSX_DEPLOYMENT_TARGET', macOSTargetVersion),
    'ios' => ('IPHONEOS_DEPLOYMENT_TARGET', iOSTargetVersion),
    _ => (null, null),
  };
  if (key == null) return {};
  if (version == null) {
    throw StateError('helix_ssh_crypto: no $targetOS deployment target');
  }
  return {key: version};
}
