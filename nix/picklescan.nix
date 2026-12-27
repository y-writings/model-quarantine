{
  lib,
  buildPythonPackage,
  fetchPypi,
  setuptools,
}:

buildPythonPackage rec {
  pname = "picklescan";
  version = "1.0.5";
  pyproject = true;
  src = fetchPypi {
    inherit pname version;
    hash = "sha256-HiIPwOfrICHutZ7nHOItaoif+59Nhtb4JyuN7+g6ud0=";
  };
  build-system = [ setuptools ];
  pythonImportsCheck = [ "picklescan.scanner" ];
  # Upstream tests download models; skip in the isolated Nix build.
  doCheck = false;
  meta = {
    description = "Security scanner detecting Python pickle files performing suspicious actions";
    homepage = "https://github.com/mmaitre314/picklescan";
    license = lib.licenses.mit;
  };
}
