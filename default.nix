{
  lib,
  stdenv,
  rustPlatform,
  bash,
  installShellFiles,
  makeWrapper,
  pinentry-curses,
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
      ./bin/git-credential-frbw
      ./LICENSE
      ./README.md
    ];
  };

  cargoLock.lockFile = ./Cargo.lock;

  nativeBuildInputs = [
    installShellFiles
    makeWrapper
  ];
  buildInputs = [ bash ];

  postInstall = ''
    install -Dm755 bin/git-credential-frbw "$out/bin/git-credential-frbw"
  ''
  + lib.optionalString (stdenv.buildPlatform.canExecute stdenv.hostPlatform) ''
    installShellCompletion --cmd frbw \
      --bash <("$out/bin/frbw" gen-completions bash) \
      --fish <("$out/bin/frbw" gen-completions fish) \
      --zsh <("$out/bin/frbw" gen-completions zsh)
  '';

  postFixup = ''
    wrapProgram "$out/bin/frbw" --set-default FRBW_AGENT "$out/bin/frbw-agent"
    wrapProgram "$out/bin/frbw-agent" --suffix PATH : "${pinentry-curses}/bin"
  '';

  meta = {
    description = "Unofficial command-line client for Bitwarden and Vaultwarden";
    homepage = "https://github.com/mi-skam/frbw";
    license = lib.licenses.mit;
    mainProgram = "frbw";
    platforms = lib.platforms.linux ++ lib.platforms.darwin;
  };
}
