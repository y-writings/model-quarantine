{
  lib,
  buildPythonPackage,
  fetchPypi,
  setuptools,
  numpy,
  jinja2,
}:

buildPythonPackage rec {
  pname = "gguf-radar";
  version = "0.2.8";
  pyproject = true;
  src = fetchPypi {
    pname = "gguf_radar";
    inherit version;
    hash = "sha256-QKz8eCV1sOs4bvDIVGWcazRejEi/f8zwwnqmTUjk88k=";
  };
  build-system = [ setuptools ];
  dependencies = [
    numpy
    jinja2
  ];
  pythonImportsCheck = [ "gguf_radar" ];
  doCheck = false;
  meta = {
    description = "Checks GGUF files and chat templates without running them";
    homepage = "https://github.com/Root0ne/gguf-radar";
    license = lib.licenses.mit;
  };
}
