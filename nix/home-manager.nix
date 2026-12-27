# Home Manager module. In dotfiles:
#
#   inputs.model-quarantine.url = "github:y-writings/model-quarantine";
#   home-manager.sharedModules = [ inputs.model-quarantine.homeManagerModules.default ];
#   programs.model-quarantine.enable = true;
{
  self,
}:
{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.programs.model-quarantine;
  json = pkgs.formats.json { };
in
{
  options.programs.model-quarantine = {
    enable = lib.mkEnableOption "model-quarantine Hugging Face model checker (working CLI name: mq)";

    package = lib.mkOption {
      type = lib.types.package;
      default = self.packages.${pkgs.stdenv.hostPlatform.system}.default;
      defaultText = lib.literalExpression "model-quarantine.packages.\${system}.default";
      description = "Package providing the checker CLI.";
    };

    extraPublishers = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      description = "Additional Hub namespaces treated as trusted publishers.";
    };

    extraConverters = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      description = "Additional Hub namespaces treated as trusted converters.";
    };
  };

  config = lib.mkIf cfg.enable {
    home.packages = [ cfg.package ];

    xdg.configFile."model-quarantine/trust.json" = lib.mkIf (
      cfg.extraPublishers != [ ] || cfg.extraConverters != [ ]
    ) {
      source = json.generate "model-quarantine-trust.json" {
        publishers = cfg.extraPublishers;
        converters = cfg.extraConverters;
      };
    };
  };
}
