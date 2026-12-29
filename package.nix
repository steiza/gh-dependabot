{ lib, buildGoModule }:

buildGoModule {
  pname = "gh-dependabot";
  version = "0.0.5";

  src = lib.fileset.toSource {
    root = ./.;

    fileset = lib.fileset.unions [
      ./go.mod
      ./go.sum
      ./main.go
      ./pkg
      ./LICENSE
    ];
  };
  vendorHash = "sha256-uhndCTKgVudwZ1amWDImnvyLdfG2XLI6iRuIT2oSklA=";

  ldflags = [ "-s" "-w" ];

  meta = {
    description = "GitHub CLI extension for interacting with Dependabot alerts and security updates";
    homepage = "https://github.com/steiza/gh-dependabot";
    license = lib.licenses.mit;
    mainProgram = "gh-dependabot";
  };
}
