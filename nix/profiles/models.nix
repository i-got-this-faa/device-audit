{ pkgs }:
[
  (pkgs.python312.withPackages (
    ps: with ps; [
      jsonschema
      numpy
      rfc3339-validator
    ]
  ))
]
