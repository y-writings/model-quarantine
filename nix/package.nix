{
  lib,
  python3,
  picklescan,
  gguf-radar,
}:

python3.pkgs.buildPythonApplication {
  pname = "model-quarantine";
  version = "0.1.0";
  pyproject = true;
  src = lib.cleanSource ../.;
  build-system = [ python3.pkgs.setuptools ];
  dependencies = [
    python3.pkgs.huggingface-hub
    picklescan
    gguf-radar
  ];
  pythonImportsCheck = [ "model_quarantine" ];
  # The CLI working name is `mq`; see model_quarantine.names.CLI_NAME.
  meta = {
    description = "Pre-use checks for Hugging Face models";
    homepage = "https://github.com/y-writings/model-quarantine";
    license = lib.licenses.mit;
    mainProgram = "mq";
  };
}
