{
  lib,
  rustPlatform,
  stdenv,
  bash,
  installShellFiles,
  makeWrapper,
  sharedAgent ? false,
}:
rustPlatform.buildRustPackage {
  pname = "frbw";
  version = (lib.importTOML ./Cargo.toml).package.version;
  src = lib.fileset.toSource {
    root = ./.;
    fileset = lib.fileset.unions [
      ./Cargo.toml
      ./Cargo.lock
      ./src
      ./bin
      ./LICENSE
    ];
  };
  cargoHash = "sha256-4t1h7lM4HDDv3geH1TiIYjrBTqEdZYssOwhVQng2GPc=";
  nativeBuildInputs = [
    installShellFiles
    makeWrapper
  ];
  buildInputs = [ bash ];
  postInstall = ''
    install -Dm755 -t "$out/bin" bin/git-credential-frbw
  ''
  + lib.optionalString (stdenv.buildPlatform.canExecute stdenv.hostPlatform) ''
    installShellCompletion --cmd frbw \
      --bash <("$out/bin/frbw" gen-completions bash) \
      --fish <("$out/bin/frbw" gen-completions fish) \
      --nushell <("$out/bin/frbw" gen-completions nushell) \
      --zsh <("$out/bin/frbw" gen-completions zsh)
  '';
  # Consumers such as Home Manager invoke the CLI by absolute path.
  postFixup = ''
    args=()
    ${lib.optionalString (sharedAgent && stdenv.hostPlatform.isDarwin) ''
      # Nix shells set their own TMPDIR. Keep one agent per user and profile.
      args+=(--run 'TMPDIR=$(/usr/bin/getconf DARWIN_USER_TEMP_DIR) || exit 1; export TMPDIR')
      wrapProgram "$out/bin/frbw-agent" "''${args[@]}"
    ''}
    wrapProgram "$out/bin/frbw" --set-default FRBW_AGENT "$out/bin/frbw-agent" "''${args[@]}"
  '';
  meta = {
    description = "Maintenance fork of the rbw Bitwarden and Vaultwarden CLI";
    homepage = "https://github.com/mi-skam/frbw";
    license = lib.licenses.mit;
    mainProgram = "frbw";
    platforms = lib.platforms.linux ++ lib.platforms.darwin;
  };
}
