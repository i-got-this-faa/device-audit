{ pkgs }:
[
  (pkgs.go_1_27.overrideAttrs (final: _: {
    version = "1.27.5";
    src = pkgs.fetchurl {
      url = "https://go.dev/dl/go${final.version}.src.tar.gz";
      hash = "sha256-cri6xmlmaxpycG8HA7q/iTbzFhg6/UzcR5rbKlmzR3k=";
    };
  }))
  pkgs.stdenv.cc
]
