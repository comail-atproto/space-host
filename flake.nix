{
  description = "Comail native Spaces broker";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  outputs = { self, nixpkgs, ... }:
    let
      systems = [ "x86_64-linux" "aarch64-linux" "aarch64-darwin" ];
      forAllSystems = nixpkgs.lib.genAttrs systems;
    in
    {
      packages = forAllSystems (system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
          patchedGo = pkgs.go_1_27.overrideAttrs (finalAttrs: _: {
            version = "1.27.5";
            src = pkgs.fetchurl {
              url = "https://go.dev/dl/go${finalAttrs.version}.src.tar.gz";
              hash = "sha256-cri6xmlmaxpycG8HA7q/iTbzFhg6/UzcR5rbKlmzR3k=";
            };
          });
          buildPatchedGoModule = pkgs.buildGoModule.override { go = patchedGo; };
          node = if pkgs.stdenv.hostPlatform.isLinux then pkgs.callPackage ./scripts/calendar-node.nix { } else pkgs.nodejs_24;
          spacesSdk = pkgs.buildNpmPackage {
            pname = "comail-stock-spaces-sdk";
            version = "20261124";
            src = self + /internal/spacesdk;
            npmDeps = pkgs.importNpmLock { npmRoot = ./internal/spacesdk; };
            npmConfigHook = pkgs.importNpmLock.npmConfigHook;
            nodejs = node;
            installPhase = "mkdir -p $out; cp bundle.mjs $out/";
          };
          comailSpacesBroker = buildPatchedGoModule {
            pname = "comail-spaces-broker";
            version = "0.1.0";
            src = self;
            postPatch = "patchShebangs internal/spacesdk/testdata";
            vendorHash = "sha256-54nz84wgSUg3CJpayApTn4/UyZK+qeMk9DoHmgh7QD4=";
            subPackages = [ "cmd/comail-spaces-broker" ];
            nativeBuildInputs = [ node pkgs.makeWrapper ];
            preBuild = "cp ${spacesSdk}/bundle.mjs internal/spacesdk/bundle.mjs";
            COMAIL_SPACES_NODE = "${node}/bin/node";
            postInstall = ''
              wrapProgram $out/bin/comail-spaces-broker --set COMAIL_SPACES_NODE ${node}/bin/node
            '';
            doCheck = true;
            checkPhase = ''go test ./...'';
            passthru = {
              comailCertificateTransitionVersion = 1;
              comailHostedApplicationValidationVersion = 4;
              comailHostedConfidentialityVersion = 1;
              comailHostedSourceSnapshotVersion = 2;
              comailHostedUnwrittenBootstrapVersion = 2;
            };
            meta.mainProgram = "comail-spaces-broker";
          };
        in
        {
          default = comailSpacesBroker;
          comail-spaces-broker = comailSpacesBroker;
        });

      checks = forAllSystems (system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
          result = import ./tests/calendar-broker-module.nix { inherit self nixpkgs; };
        in {
          calendar-broker-config = assert result.passed;
            pkgs.runCommand "calendar-broker-config" { } "touch $out";
        });

      nixosModules.default = { config, lib, pkgs, ... }:
        let
          brokerCfg = config.services.comail-spaces-broker;
          transitionCfg = brokerCfg.certificateTransition;
          releaseSlots = brokerCfg.releaseSlots;
          calendarCfg = brokerCfg.calendar;
          contactsCfg = brokerCfg.contacts;
          filesCfg = brokerCfg.files;
          filesCredentialSources = map toString (lib.optional filesCfg.enable filesCfg.inboxAssertionPublicKeyFile);
          contactsCredentialSources = map toString (lib.optional contactsCfg.enable contactsCfg.inboxAssertionPublicKeyFile);
          personalCfg = calendarCfg.personal;
          calendarProfileIds = [ calendarCfg.ownerProfileId calendarCfg.membershipProfileId calendarCfg.memberProfileId ]
            ++ lib.optionals (personalCfg != null) ([ personalCfg.ownerProfileId personalCfg.memberProfileId ]
              ++ lib.filter (id: id != "") [ personalCfg.ownerSourcesProfileId personalCfg.memberSourcesProfileId ]);
          calendarCredentialSources = map toString (lib.optionals calendarCfg.enable ([
            calendarCfg.inboxAssertionPublicKeyFile
          ] ++ lib.filter (path: path != null) [ calendarCfg.ownerTokenFile calendarCfg.ownerSessionIdFile calendarCfg.membershipSessionIdFile ]));
          mailCredentialSources = map toString ([ brokerCfg.relayTokenFile ]
            ++ lib.optional brokerCfg.authority.enable brokerCfg.authority.tokenFile
            ++ lib.optional brokerCfg.certificationRelay.enable brokerCfg.certificationRelay.tokenFile
            ++ map (account: account.authorityEvidenceFile)
              (builtins.filter (account: account.authorityEvidenceFile != null) brokerCfg.accounts)
            ++ map (provider: provider.authorityEvidenceFile) brokerCfg.certifiedProviders);
          selectedBinary = binary: selection: pkgs.writeShellScript "selected-${binary}" ''
            set -euo pipefail
            root=${brokerCfg.independentReleaseRoot}
            target=$(${pkgs.coreutils}/bin/readlink -f ${if selection == null then ''"$root/current"'' else lib.escapeShellArg selection})
            case "$target" in
              "$root"/releases/*/dist) ;;
              *) echo "invalid space-host selection" >&2; exit 1 ;;
            esac
            release=$(${pkgs.coreutils}/bin/dirname "$target")
            identity=$(${pkgs.coreutils}/bin/basename "$release")
            [[ "$identity" =~ ^([0-9a-f]{40}-[0-9a-f]{16}|v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*))$ ]]
            test -f "$release/.complete"
            test -x "$target/bin/${binary}"
            export COMAIL_RELEASE_IDENTITY="$identity"
            exec "$target/bin/${binary}" "$@"
          '';
          brokerCredentialDir = unit: "/run/credentials/${unit}.service";
          # Certified accounts keep their evidence file under a stable index
          # shared by the config JSON path and the systemd LoadCredential name.
          # Live-check accounts carry no evidence material at all.
          brokerAccounts = credentials: lib.imap0
            (index: account:
              (builtins.removeAttrs account [ "authorityEvidenceFile" ]) // {
                authorityEvidenceFile = if account.authorityEvidenceFile != null
                  then "${credentials}/authority-evidence-${toString index}"
                  else "";
              })
            brokerCfg.accounts;
          brokerAuthorityEvidenceCredentials = lib.flatten (lib.imap0
            (index: account:
              lib.optional (account.authorityEvidenceFile != null)
                "authority-evidence-${toString index}:${toString account.authorityEvidenceFile}")
            brokerCfg.accounts);
          brokerCertifiedProviders = credentials: lib.imap0
            (index: provider:
              (builtins.removeAttrs provider [ "authorityEvidenceFile" ]) // {
                authorityEvidenceFile = "${credentials}/certified-provider-evidence-${toString index}";
              })
            brokerCfg.certifiedProviders;
          brokerCertifiedProviderEvidenceCredentials = lib.imap0
            (index: provider: "certified-provider-evidence-${toString index}:${toString provider.authorityEvidenceFile}")
            brokerCfg.certifiedProviders;
          transitionConfigFile = if transitionCfg == null then null else
            pkgs.writeText "comail-provider-certificate-transition.json" (builtins.toJSON {
              inherit (transitionCfg) origin previousCertificateSha256 nextCertificateSha256 direction;
              previousEvidenceFile = "${brokerCredentialDir "comail-spaces-broker"}/transition-previous-evidence";
              nextEvidenceFile = "${brokerCredentialDir "comail-spaces-broker"}/transition-next-evidence";
              brokerConfigFile = toString (brokerConfigFile (brokerCredentialDir "comail-spaces-broker") brokerCfg.listen);
              vaultFile = "/var/lib/comail-spaces-broker/oauth.vault";
              vaultKeyFile = "/var/lib/comail-spaces-broker/oauth-vault.key";
            });
          brokerConfigFile = credentials: listen: pkgs.writeText "comail-spaces-broker.json" (builtins.toJSON ({
            enabled = true;
            inherit listen;
            inherit (brokerCfg) brokerOrigin returnUrl plcOrigin proofTimeoutSeconds shutdownSeconds;
            relayTokenFile = "${credentials}/relay-token";
            authorityEnabled = brokerCfg.authority.enable;
            inboxLoginEnabled = brokerCfg.inboxLogin;
            authorityTokenFile = if brokerCfg.authority.enable then "${credentials}/authority-token" else "";
            certificationRelayEnabled = brokerCfg.certificationRelay.enable;
            certificationRelayTokenFile = if brokerCfg.certificationRelay.enable then "${credentials}/certification-relay-token" else "";
            certificationRelayTtlSeconds = if brokerCfg.certificationRelay.enable then brokerCfg.certificationRelay.ttlSeconds else 0;
            certificationRelayMaxPending = if brokerCfg.certificationRelay.enable then brokerCfg.certificationRelay.maxPending else 0;
            vaultFile = "/var/lib/comail-spaces-broker/oauth.vault";
            vaultKeyFile = "/var/lib/comail-spaces-broker/oauth-vault.key";
            accounts = brokerAccounts credentials;
            certifiedProviders = brokerCertifiedProviders credentials;
          } // lib.optionalAttrs (brokerCfg.privateFixture != null) {
            inherit (brokerCfg) privateFixture;
          } // lib.optionalAttrs brokerCfg.allowEmptyAccounts {
            allowEmptyAccounts = true;
          } // lib.optionalAttrs (brokerCfg.mailboxReplacementFile != null) {
            mailboxReplacementFile = "${credentials}/mailbox-replacements";
          } // lib.optionalAttrs (brokerCfg.inboxSharedOAuthKeyFile != null) {
            inboxSharedOAuthKeyFile = "${credentials}/inbox-oauth-app-key";
            inherit (brokerCfg) inboxSharedOAuthProviders;
          } // lib.optionalAttrs (brokerCfg.authority.submissionInboxTokenFile != null) {
            submissionInboxTokenFile = "${credentials}/submission-inbox-token";
          } // lib.optionalAttrs (brokerCfg.authority.submissionRelayTokenFile != null) {
            submissionRelayTokenFile = "${credentials}/submission-relay-token";
          } // lib.optionalAttrs calendarCfg.enable {
            calendar = {
              enabled = true;
              epoch = "spaces-alpha-20261001-calendar-prototype-v1";
              inherit (calendarCfg) inboxIssuer returnUrl timestampedWrites;
              inboxAssertionPublicKeyFile = "${credentials}/calendar-inbox-assertion-key";
              vaultFile = "/var/lib/comail-spaces-broker/calendar.vault";
              vaultKeyFile = "/var/lib/comail-spaces-broker/calendar-vault.key";
            } // lib.optionalAttrs calendarCfg.permanentNames { permanentNames = true; }
            // lib.optionalAttrs calendarCfg.perAccount { perAccount = true; }
            // lib.optionalAttrs (!calendarCfg.perAccount) {
              inherit (calendarCfg) ownerDid ownerPdsOrigin memberDid memberPdsOrigin spaceKey role policyId expiresAt ownerProfileId membershipProfileId memberProfileId;
              ownerTokenFile = "${credentials}/calendar-owner-token";
            } // lib.optionalAttrs (calendarCfg.ownerSessionIdFile != null) {
              ownerSessionIdFile = "${credentials}/calendar-owner-session";
            } // lib.optionalAttrs (calendarCfg.membershipSessionIdFile != null) {
              membershipSessionIdFile = "${credentials}/calendar-membership-session";
            } // lib.optionalAttrs (personalCfg != null) {
              personal = {
                inherit (personalCfg) epoch spaceKey ownerProfileId memberProfileId;
              } // lib.optionalAttrs (personalCfg.ownerSourcesProfileId != "" || personalCfg.memberSourcesProfileId != "") {
                inherit (personalCfg) ownerSourcesProfileId memberSourcesProfileId;
              };
            };
          } // lib.optionalAttrs contactsCfg.enable {
            contacts = {
              enabled = true;
              epoch = "spaces-alpha-20261015-personal-contacts-v1-jscontact-rfc9553";
              inherit (contactsCfg) inboxIssuer returnUrl;
              inboxAssertionPublicKeyFile = "${credentials}/contacts-inbox-assertion-key";
              vaultFile = "/var/lib/comail-spaces-broker/contacts.vault";
              vaultKeyFile = "/var/lib/comail-spaces-broker/contacts-vault.key";
            } // lib.optionalAttrs contactsCfg.perAccount { perAccount = true; }
            // lib.optionalAttrs (!contactsCfg.perAccount) {
              inherit (contactsCfg) actorDid pdsOrigin spaceKey profileId addressBookId;
            };
          } // lib.optionalAttrs filesCfg.enable {
            files = {
              enabled = true;
              epoch = "spaces-alpha-20261015-file-personal-record-chunks-v1";
              inherit (filesCfg) inboxIssuer returnUrl privateByteTransportQualified;
              inboxAssertionPublicKeyFile = "${credentials}/files-inbox-assertion-key";
              vaultFile = "/var/lib/comail-spaces-broker/files.vault";
              vaultKeyFile = "/var/lib/comail-spaces-broker/files-vault.key";
            } // lib.optionalAttrs filesCfg.perAccount { perAccount = true; }
            // lib.optionalAttrs (filesCfg.privateByteQualifications != [ ]) {
              privateByteQualifications = map (qualification: { inherit (qualification) origin epoch; }
                // lib.optionalAttrs qualification.blobWrites { blobWrites = true; }) filesCfg.privateByteQualifications;
            }
            // lib.optionalAttrs filesCfg.hierarchyWrites { hierarchyWrites = true; }
            // lib.optionalAttrs filesCfg.cleanupReport { cleanupLedgerFile = "/var/lib/comail-spaces-broker/files-cleanup.db"; }
            // lib.optionalAttrs (!filesCfg.perAccount) {
              inherit (filesCfg) actorDid pdsOrigin spaceKey profileId;
            };
          }));
        in
        {
          options.services = {
            comail-spaces-broker = {
              enable = lib.mkEnableOption "production-dark Comail official Spaces onboarding broker";
              independentReleaseRoot = lib.mkOption {
                type = lib.types.nullOr lib.types.str;
                default = null;
                description = "Completed app-owned broker release root; null keeps pinned packages.";
              };
              releaseSlots = lib.mkOption {
                type = lib.types.nullOr (lib.types.submodule {
                  options = {
                    selectionDirectory = lib.mkOption {
                      type = lib.types.str;
                      description = "Directory containing the primary and standby release links.";
                    };
                    standbyPort = lib.mkOption {
                      type = lib.types.port;
                      description = "Private IPv4 loopback port for the standby broker.";
                    };
                  };
                });
                default = null;
                description = "Let a host deployment controller start either broker slot with the shared vault.";
              };
              package = lib.mkOption {
                type = lib.types.package;
                default = self.packages.${pkgs.stdenv.hostPlatform.system}.comail-spaces-broker;
                defaultText = lib.literalExpression "self.packages.\${pkgs.stdenv.hostPlatform.system}.comail-spaces-broker";
              };
              certificateTransition = lib.mkOption {
                default = null;
                description = "Explicit reviewed offline provider-certificate transition before broker startup; null leaves the registry unchanged.";
                type = lib.types.nullOr (lib.types.submodule {
                  options = {
                    origin = lib.mkOption { type = lib.types.str; };
                    previousEvidenceFile = lib.mkOption { type = lib.types.path; };
                    nextEvidenceFile = lib.mkOption { type = lib.types.path; };
                    previousCertificateSha256 = lib.mkOption { type = lib.types.strMatching "[0-9a-f]{64}"; };
                    nextCertificateSha256 = lib.mkOption { type = lib.types.strMatching "[0-9a-f]{64}"; };
                    direction = lib.mkOption { type = lib.types.enum [ "forward" "rollback" ]; };
                  };
                });
              };
              listen = lib.mkOption { type = lib.types.str; default = "127.0.0.1:39095"; };
              brokerOrigin = lib.mkOption { type = lib.types.str; description = "Exact public HTTPS origin serving broker callbacks and metadata."; };
              returnUrl = lib.mkOption { type = lib.types.str; default = "https://comail.at/webmail/login"; };
              relayTokenFile = lib.mkOption { type = lib.types.path; description = "Runtime source for the independent relay-to-broker bearer."; };
              inboxLogin = lib.mkEnableOption "one combined mail, calendar, contacts and files consent at normal Inbox login for every admitted account";
              mailboxReplacementFile = lib.mkOption {
                type = lib.types.nullOr lib.types.path;
                default = null;
                description = "Owner-only JSON plan for approved mailbox replacements after a PDS move.";
              };
              inboxSharedOAuthKeyFile = lib.mkOption {
                type = lib.types.nullOr lib.types.path;
                default = null;
                description = "Runtime file holding the existing Inbox application signing key for the root OAuth client.";
              };
              inboxSharedOAuthProviders = lib.mkOption {
                type = lib.types.listOf lib.types.str;
                default = [ ];
                description = "Exact HTTPS provider origins qualified for new Spaces authorization with the root Inbox client.";
              };
              authority = {
                enable = lib.mkEnableOption "default-off official-v3 mailbox authority endpoint";
                tokenFile = lib.mkOption {
                  type = lib.types.nullOr lib.types.path;
                  default = null;
                  description = "Runtime source for the official-v3 authority bearer, distinct from the onboarding relay bearer.";
                };
                submissionInboxTokenFile = lib.mkOption {
                  type = lib.types.nullOr lib.types.path;
                  default = null;
                  description = "Runtime source for Inbox-only PDS submission intents, cancellation and recovery reads.";
                };
                submissionRelayTokenFile = lib.mkOption {
                  type = lib.types.nullOr lib.types.path;
                  default = null;
                  description = "Runtime source for Relay-only PDS send claims, message reads and SMTP results.";
                };
              };
              certificationRelay = {
                enable = lib.mkEnableOption "default-off public OAuth callback rendezvous for operator-run PDS certification";
                tokenFile = lib.mkOption {
                  type = lib.types.nullOr lib.types.path;
                  default = null;
                  description = "Runtime source for the certification relay bearer, distinct from all production runtime bearers.";
                };
                ttlSeconds = lib.mkOption { type = lib.types.ints.between 1 3600; default = 600; };
                maxPending = lib.mkOption { type = lib.types.ints.between 1 128; default = 8; };
              };
              calendar = {
                enable = lib.mkEnableOption "calendar broker configuration for accounts admitted to Inbox";
                perAccount = lib.mkEnableOption "account calendars through the existing Spaces admission directory";
                permanentNames = lib.mkEnableOption "permanent names for new account calendars after compatibility and publication are verified";
                timestampedWrites = lib.mkEnableOption "timestamped calendar revisions after all readers support revision-v2";
                personal = lib.mkOption {
                  default = null;
                  description = "Optional actor-private calendar profiles and separately authorized source profiles.";
                  type = lib.types.nullOr (lib.types.submodule {
                    options = {
                      epoch = lib.mkOption {
                        type = lib.types.enum [ "spaces-alpha-20261001-calendar-personal-prototype-v1" ];
                        default = "spaces-alpha-20261001-calendar-personal-prototype-v1";
                      };
                      spaceKey = lib.mkOption { type = lib.types.str; default = ""; };
                      ownerProfileId = lib.mkOption { type = lib.types.str; default = ""; };
                      memberProfileId = lib.mkOption { type = lib.types.str; default = ""; };
                      ownerSourcesProfileId = lib.mkOption { type = lib.types.str; default = ""; };
                      memberSourcesProfileId = lib.mkOption { type = lib.types.str; default = ""; };
                    };
                  });
                };
                inboxIssuer = lib.mkOption { type = lib.types.str; };
                ownerDid = lib.mkOption { type = lib.types.str; default = ""; };
                ownerPdsOrigin = lib.mkOption { type = lib.types.str; default = ""; };
                memberDid = lib.mkOption { type = lib.types.str; default = ""; };
                memberPdsOrigin = lib.mkOption { type = lib.types.str; default = ""; };
                returnUrl = lib.mkOption { type = lib.types.str; description = "Exact existing Bulwark calendar URL accepted by the deployed broker."; };
                spaceKey = lib.mkOption { type = lib.types.str; default = ""; };
                role = lib.mkOption { type = lib.types.enum [ "editor" "viewer" ]; default = "viewer"; };
                policyId = lib.mkOption { type = lib.types.str; default = ""; };
                expiresAt = lib.mkOption { type = lib.types.str; default = ""; description = "RFC3339 membership offer expiry, validated by the broker at startup."; };
                ownerProfileId = lib.mkOption { type = lib.types.str; default = ""; };
                membershipProfileId = lib.mkOption { type = lib.types.str; default = ""; };
                memberProfileId = lib.mkOption { type = lib.types.str; default = ""; };
                ownerTokenFile = lib.mkOption { type = lib.types.nullOr lib.types.path; default = null; description = "Runtime source for the independent calendar owner bearer."; };
                inboxAssertionPublicKeyFile = lib.mkOption { type = lib.types.path; description = "Runtime source for the Inbox calendar assertion public key."; };
                ownerSessionIdFile = lib.mkOption {
                  type = lib.types.nullOr lib.types.path;
                  default = null;
                  description = "Optional legacy owner session reference; null uses only browser-promoted references in the encrypted calendar vault.";
                };
                membershipSessionIdFile = lib.mkOption {
                  type = lib.types.nullOr lib.types.path;
                  default = null;
                  description = "Optional legacy membership-management session reference; null uses only browser-promoted references in the encrypted calendar vault.";
                };
              };
              files = {
                enable = lib.mkEnableOption "private files with separate browser consent";
                perAccount = lib.mkOption { type = lib.types.bool; default = false; description = "Use each admitted account's own PDS and private file Space."; };
                hierarchyWrites = lib.mkOption {
                  type = lib.types.bool;
                  default = false;
                  description = "Allow folder and nested-file writes after compatible readers are deployed.";
                };
                cleanupReport = lib.mkOption {
                  type = lib.types.bool;
                  default = false;
                  description = "Log how many old file bytes a cleanup would remove. Nothing is deleted. Requires perAccount.";
                };
                privateByteTransportQualified = lib.mkOption {
                  type = lib.types.bool;
                  default = false;
                  description = "Allow file data only after independent privacy qualification of the exact provider; consent remains available while false.";
                };
                privateByteQualifications = lib.mkOption {
                  default = [ ];
                  description = "Exact PDS origins and file epochs independently qualified for per-account private bytes.";
                  type = lib.types.listOf (lib.types.submodule {
                    options = {
                      origin = lib.mkOption { type = lib.types.str; };
                      epoch = lib.mkOption { type = lib.types.str; };
                      blobWrites = lib.mkOption {
                        type = lib.types.bool;
                        default = false;
                        description = "Save new files as private PDS blobs after a separate blob privacy check of this provider.";
                      };
                    };
                  });
                };
                actorDid = lib.mkOption { type = lib.types.str; default = ""; };
                pdsOrigin = lib.mkOption { type = lib.types.str; default = ""; };
                spaceKey = lib.mkOption { type = lib.types.str; default = "private"; };
                profileId = lib.mkOption { type = lib.types.str; default = ""; };
                inboxIssuer = lib.mkOption { type = lib.types.str; default = ""; };
                returnUrl = lib.mkOption { type = lib.types.str; default = ""; };
                inboxAssertionPublicKeyFile = lib.mkOption {
                  type = lib.types.path;
                  default = "/run/keys/comail-files-inbox-assertion.pub";
                  description = "Runtime source for an independent Inbox files assertion public key.";
                };
              };
              contacts = {
                enable = lib.mkEnableOption "private contacts with separate browser consent";
                perAccount = lib.mkOption { type = lib.types.bool; default = false; description = "Use each admitted account's own PDS and private contacts Space."; };
                actorDid = lib.mkOption { type = lib.types.str; default = ""; };
                pdsOrigin = lib.mkOption { type = lib.types.str; default = ""; };
                spaceKey = lib.mkOption { type = lib.types.str; default = "personal"; };
                profileId = lib.mkOption { type = lib.types.str; default = ""; };
                addressBookId = lib.mkOption { type = lib.types.str; default = if contactsCfg.perAccount then "" else "personal-address-book"; };
                inboxIssuer = lib.mkOption { type = lib.types.str; default = ""; };
                returnUrl = lib.mkOption { type = lib.types.str; default = ""; };
                inboxAssertionPublicKeyFile = lib.mkOption {
                  type = lib.types.path;
                  default = "/run/keys/comail-contacts-inbox-assertion.pub";
                  description = "Runtime source for an independent Inbox contacts assertion public key.";
                };
              };
              plcOrigin = lib.mkOption { type = lib.types.str; default = "https://plc.directory"; };
              proofTimeoutSeconds = lib.mkOption { type = lib.types.ints.between 1 60; default = 30; };
              shutdownSeconds = lib.mkOption { type = lib.types.ints.between 1 60; default = 10; };
              privateFixture = lib.mkOption {
                default = null;
                description = "Exact private Snowglobe transport for up to two synthetic staging mailboxes.";
                type = lib.types.nullOr (lib.types.submodule {
                  options = {
                    pdsOrigin = lib.mkOption { type = lib.types.str; };
                    plcOrigin = lib.mkOption { type = lib.types.str; };
                    metadataOrigin = lib.mkOption { type = lib.types.str; };
                    socketPath = lib.mkOption { type = lib.types.str; };
                    caFile = lib.mkOption { type = lib.types.str; };
                  };
                });
              };
              allowEmptyAccounts = lib.mkOption {
                type = lib.types.bool;
                default = false;
                description = "Run without configured accounts while authority is disabled.";
              };
              accounts = lib.mkOption {
                default = [ ];
                description = "Optional official Spaces account and mailbox seeds; enabled authority also admits OAuth-verified accounts dynamically.";
                type = lib.types.listOf (lib.types.submodule {
                  options = {
                    did = lib.mkOption { type = lib.types.str; };
                    handle = lib.mkOption { type = lib.types.str; default = ""; description = "Optional advisory handle; the exact DID remains authoritative."; };
                    pdsOrigin = lib.mkOption { type = lib.types.str; };
                    spaceHostOrigin = lib.mkOption { type = lib.types.str; };
                    spaceKey = lib.mkOption { type = lib.types.str; default = "primary"; };
                    groupMail = lib.mkEnableOption "storage in an existing private Atmosphere Group mailbox";
                    provisioningMetadataPath = lib.mkOption { type = lib.types.str; };
                    steadyMetadataPath = lib.mkOption { type = lib.types.str; };
                    authorityCertificateSha256 = lib.mkOption {
                      type = lib.types.strMatching "([0-9a-f]{64})?";
                      default = "";
                      description = "Optional exact official-v3 authority evidence digest, paired with its evidence file; live-check accounts configure neither.";
                    };
                    authorityEvidenceFile = lib.mkOption {
                      type = lib.types.nullOr lib.types.path;
                      default = null;
                      description = "Runtime source for the owner-only official-v3 authority evidence matching the configured digest.";
                    };
                  };
                });
              };
              certifiedProviders = lib.mkOption {
                default = [ ];
                description = "Existing provider evidence pins validated at startup; these do not restrict dynamic OAuth-verified account admission.";
                type = lib.types.listOf (lib.types.submodule {
                  options = {
                    origin = lib.mkOption { type = lib.types.str; };
                    authorityCertificateSha256 = lib.mkOption {
                      type = lib.types.strMatching "[0-9a-f]{64}";
                      description = "Exact official-v3 provider-epoch authority evidence digest.";
                    };
                    authorityEvidenceFile = lib.mkOption {
                      type = lib.types.path;
                      description = "Runtime source for owner-only official-v3 authority evidence matching the configured provider origin and digest.";
                    };
                  };
                });
              };
            };
          };

          config = lib.mkMerge [
            (lib.mkIf brokerCfg.enable {
              assertions = [
                {
                  assertion = releaseSlots == null || (
                    brokerCfg.independentReleaseRoot != null
                    && transitionCfg == null
                    && lib.hasPrefix "/" releaseSlots.selectionDirectory
                    && lib.hasPrefix "127.0.0.1:" brokerCfg.listen
                    && releaseSlots.standbyPort > 0
                    && brokerCfg.listen != "127.0.0.1:${toString releaseSlots.standbyPort}"
                  );
                  message = "comail-spaces-broker release slots require distinct loopback listeners, completed releases and no active certificate transition";
                }
                {
                  assertion = transitionCfg == null || (brokerCfg.authority.enable &&
                    (brokerCfg.package.comailCertificateTransitionVersion or 0) == 1);
                  message = "comail-spaces-broker certificate transition requires the enabled authority and a pinned transition-capable package";
                }
                {
                  assertion = transitionCfg == null || (transitionCfg.previousCertificateSha256 != transitionCfg.nextCertificateSha256 &&
                    lib.any (provider: provider.origin == transitionCfg.origin && provider.authorityCertificateSha256 ==
                      (if transitionCfg.direction == "forward" then transitionCfg.nextCertificateSha256 else transitionCfg.previousCertificateSha256))
                      brokerCfg.certifiedProviders);
                  message = "comail-spaces-broker certificate transition must match the target broker provider pin";
                }
                {
                  assertion = transitionCfg == null || (transitionCfg.previousEvidenceFile != transitionCfg.nextEvidenceFile &&
                    lib.all (path: !(lib.hasPrefix "/nix/store/" (toString path)) &&
                      !(lib.hasPrefix "/var/lib/comail-spaces-broker/" (toString path)))
                      [ transitionCfg.previousEvidenceFile transitionCfg.nextEvidenceFile ]);
                  message = "comail-spaces-broker certificate transition reports must be distinct runtime evidence files";
                }
                {
                  assertion = !brokerCfg.inboxLogin || (brokerCfg.authority.enable &&
                    calendarCfg.enable && calendarCfg.perAccount && contactsCfg.enable && contactsCfg.perAccount &&
                    filesCfg.enable && filesCfg.perAccount);
                  message = "comail-spaces-broker Inbox login requires account calendars, contacts and files";
                }
                {
                  assertion = (brokerCfg.inboxSharedOAuthProviders == [ ] || brokerCfg.inboxSharedOAuthKeyFile != null) &&
                    (brokerCfg.inboxSharedOAuthKeyFile == null || (brokerCfg.inboxLogin &&
                      !(lib.hasPrefix "/nix/store/" (toString brokerCfg.inboxSharedOAuthKeyFile)) &&
                      !(builtins.elem (toString brokerCfg.inboxSharedOAuthKeyFile)
                        (mailCredentialSources ++ calendarCredentialSources ++ contactsCredentialSources ++ filesCredentialSources))));
                  message = "comail-spaces-broker shared Inbox OAuth requires its own runtime signing credential and enabled Inbox login";
                }
                {
                  assertion = !filesCfg.enable || (filesCfg.inboxIssuer != "" && filesCfg.returnUrl != "" &&
                    (if filesCfg.perAccount then brokerCfg.authority.enable && filesCfg.actorDid == "" &&
                      filesCfg.pdsOrigin == "" && filesCfg.profileId == "" && filesCfg.spaceKey == "private"
                    else lib.all (value: value != "") [ filesCfg.actorDid filesCfg.pdsOrigin filesCfg.spaceKey filesCfg.profileId ]));
                  message = "comail-spaces-broker files require an exact actor, provider, Space, profile, issuer and return URL";
                }
                {
                  assertion = !filesCfg.cleanupReport || (filesCfg.enable && filesCfg.perAccount);
                  message = "comail-spaces-broker files cleanup report requires per-account files";
                }
                {
                  assertion = !filesCfg.enable ||
                    (builtins.length filesCfg.privateByteQualifications <= 128
                    && (if filesCfg.perAccount then !filesCfg.privateByteTransportQualified || filesCfg.privateByteQualifications != [ ]
                        else filesCfg.privateByteQualifications == [ ])
                    && builtins.length (lib.unique (map (qualification: qualification.origin) filesCfg.privateByteQualifications)) == builtins.length filesCfg.privateByteQualifications
                    && lib.all (qualification: lib.hasPrefix "https://" qualification.origin && qualification.epoch == "spaces-alpha-20261015-file-personal-record-chunks-v1") filesCfg.privateByteQualifications);
                  message = "comail-spaces-broker per-account files require unique qualified HTTPS PDS origins bound to the exact file epoch";
                }
                {
                  assertion = !filesCfg.enable || lib.all (path:
                    !(lib.hasPrefix "/nix/store/" path) && !(lib.hasPrefix "/var/lib/comail-spaces-broker/" path) &&
                    !(builtins.elem path (mailCredentialSources ++ calendarCredentialSources ++ contactsCredentialSources))
                  ) filesCredentialSources;
                  message = "comail-spaces-broker files assertion key must be a runtime source separate from other profiles and broker state";
                }
                {
                  assertion = !contactsCfg.enable || (contactsCfg.inboxIssuer != "" && contactsCfg.returnUrl != "" &&
                    (if contactsCfg.perAccount then brokerCfg.authority.enable && contactsCfg.actorDid == "" &&
                      contactsCfg.pdsOrigin == "" && contactsCfg.profileId == "" && contactsCfg.addressBookId == "" && contactsCfg.spaceKey == "personal"
                    else lib.all (value: value != "") [ contactsCfg.actorDid contactsCfg.pdsOrigin contactsCfg.spaceKey contactsCfg.profileId contactsCfg.addressBookId ]));
                  message = "comail-spaces-broker contacts require an exact actor, provider, Space, profile, address book, issuer and return URL";
                }
                {
                  assertion = !contactsCfg.enable || lib.all (path:
                    !(lib.hasPrefix "/nix/store/" path) &&
                    !(lib.hasPrefix "/var/lib/comail-spaces-broker/" path) &&
                    !(builtins.elem path (mailCredentialSources ++ calendarCredentialSources))
                  ) contactsCredentialSources;
                  message = "comail-spaces-broker contacts assertion key must be a runtime source separate from mail, calendar and broker state";
                }
                {
                  assertion = !calendarCfg.enable || (if calendarCfg.perAccount then
                    brokerCfg.authority.enable && calendarCfg.ownerTokenFile == null &&
                    calendarCfg.ownerDid == "" && calendarCfg.memberDid == "" &&
                    calendarCfg.ownerPdsOrigin == "" && calendarCfg.memberPdsOrigin == "" &&
                    calendarCfg.spaceKey == "" && calendarCfg.policyId == "" && calendarCfg.expiresAt == "" &&
                    lib.all (id: id == "") calendarProfileIds && personalCfg == null &&
                    calendarCfg.ownerSessionIdFile == null && calendarCfg.membershipSessionIdFile == null
                    else calendarCfg.ownerTokenFile != null);
                  message = "comail-spaces-broker account calendars use Spaces admission, without fixed identities, offers or owner credentials";
                }
                {
                  assertion = !calendarCfg.permanentNames || (calendarCfg.enable && calendarCfg.perAccount);
                  message = "comail-spaces-broker permanent names require enabled account calendars";
                }
                {
                  assertion = !calendarCfg.enable || personalCfg == null ||
                    ((personalCfg.ownerSourcesProfileId == "") == (personalCfg.memberSourcesProfileId == "") &&
                      lib.all (id: id != "") calendarProfileIds &&
                      lib.length (lib.unique calendarProfileIds) == lib.length calendarProfileIds);
                  message = "comail-spaces-broker calendar personal profiles must be distinct from shared profiles and source profiles must be paired";
                }
                {
                  assertion = !calendarCfg.enable ||
                    (lib.length (lib.unique calendarCredentialSources) == lib.length calendarCredentialSources &&
                      lib.all (path: !(builtins.elem path (mailCredentialSources ++ [
                        "/var/lib/comail-spaces-broker/oauth.vault"
                        "/var/lib/comail-spaces-broker/oauth-vault.key"
                        "/var/lib/comail-spaces-broker/calendar.vault"
                        "/var/lib/comail-spaces-broker/calendar-vault.key"
                      ]))) calendarCredentialSources);
                  message = "comail-spaces-broker calendar credential sources must be distinct from each other, mail credentials and broker state";
                }
                {
                  assertion = lib.all (path: !lib.hasPrefix "/nix/store/" (toString path)) calendarCredentialSources;
                  message = "comail-spaces-broker calendar credentials must be runtime files outside the Nix store";
                }
                { assertion = lib.hasPrefix "https://" brokerCfg.brokerOrigin; message = "comail-spaces-broker brokerOrigin must use HTTPS"; }
                {
                  assertion = if brokerCfg.privateFixture == null then
                    brokerCfg.returnUrl == "https://comail.at/webmail/login"
                  else
                    brokerCfg.brokerOrigin == (config.systemd.services.comail-spaces-broker.environment.COMAIL_SPACES_FIXTURE_BROKER_ORIGIN or "https://broker.fixture.example")
                    && brokerCfg.returnUrl == "${brokerCfg.brokerOrigin}/webmail/login";
                  message = "comail-spaces-broker returnUrl is fixed";
                }
                {
                  assertion = if brokerCfg.allowEmptyAccounts
                    then brokerCfg.accounts == [ ] && !brokerCfg.authority.enable
                    else brokerCfg.accounts != [ ] || brokerCfg.authority.enable;
                  message = "comail-spaces-broker requires a seed account unless authority or explicit empty-account mode is enabled";
                }
                {
                  assertion = lib.all (account: lib.hasPrefix "https://" account.pdsOrigin && account.spaceHostOrigin == account.pdsOrigin) brokerCfg.accounts;
                  message = "comail-spaces-broker accounts require one exact shared HTTPS PDS/space-host origin";
                }
                {
                  assertion = if brokerCfg.authority.enable then brokerCfg.authority.tokenFile != null else brokerCfg.authority.tokenFile == null;
                  message = "comail-spaces-broker authority tokenFile must be set exactly when authority is enabled";
                }
                {
                  assertion = !brokerCfg.authority.enable || brokerCfg.authority.tokenFile != brokerCfg.relayTokenFile;
                  message = "comail-spaces-broker authority and onboarding relay bearers must be distinct files";
                }
                {
                  assertion = (brokerCfg.authority.submissionInboxTokenFile == null) == (brokerCfg.authority.submissionRelayTokenFile == null) &&
                    ((brokerCfg.authority.submissionInboxTokenFile == null) || brokerCfg.authority.enable);
                  message = "comail-spaces-broker submission roles require both tokens and enabled authority";
                }
                {
                  assertion = brokerCfg.authority.submissionInboxTokenFile == null ||
                    (lib.length (lib.unique (map toString [
                      brokerCfg.authority.submissionInboxTokenFile brokerCfg.authority.submissionRelayTokenFile
                      brokerCfg.authority.tokenFile brokerCfg.relayTokenFile
                    ] ++ lib.optional brokerCfg.certificationRelay.enable brokerCfg.certificationRelay.tokenFile)) ==
                      (4 + (if brokerCfg.certificationRelay.enable then 1 else 0)) &&
                    lib.all (path: !lib.hasPrefix "/nix/store/" path) (map toString [
                      brokerCfg.authority.submissionInboxTokenFile brokerCfg.authority.submissionRelayTokenFile
                    ]));
                  message = "comail-spaces-broker submission role bearers must be distinct runtime files";
                }
                {
                  assertion = if brokerCfg.certificationRelay.enable then brokerCfg.certificationRelay.tokenFile != null else brokerCfg.certificationRelay.tokenFile == null;
                  message = "comail-spaces-broker certification relay tokenFile must be set exactly when enabled";
                }
                {
                  assertion = !brokerCfg.certificationRelay.enable ||
                    (brokerCfg.certificationRelay.tokenFile != brokerCfg.relayTokenFile &&
                      brokerCfg.certificationRelay.tokenFile != brokerCfg.authority.tokenFile);
                  message = "comail-spaces-broker certification relay bearer must be distinct from runtime bearers";
                }
                {
                  # An account pins a certificate exactly when it also supplies
                  # the matching owner-only evidence file. Live-check accounts
                  # configure neither and are proven during their authenticated
                  # login; legacy certified accounts keep both.
                  assertion = lib.all
                    (account:
                      (account.authorityCertificateSha256 != "" && account.authorityEvidenceFile != null) ||
                      (account.authorityCertificateSha256 == "" && account.authorityEvidenceFile == null))
                    brokerCfg.accounts;
                  message = "comail-spaces-broker accounts must configure certificate digest and evidence file together, or neither for live-check admission";
                }
                {
                  assertion = brokerCfg.authority.enable || lib.all (account: account.authorityCertificateSha256 == "") brokerCfg.accounts;
                  message = "comail-spaces-broker certificates require the authority endpoint";
                }
                {
                  assertion = brokerCfg.authority.enable || brokerCfg.certifiedProviders == [ ];
                  message = "comail-spaces-broker certified providers require the authority endpoint";
                }
                {
                  assertion = lib.all (provider: lib.hasPrefix "https://" provider.origin) brokerCfg.certifiedProviders;
                  message = "comail-spaces-broker certified providers require exact HTTPS origins";
                }
              ];
              systemd.services =
                let
                  service = { name, listen, selection }: {
                    description = "Comail official Spaces onboarding broker";
                    environment.COMAIL_SPACES_NODE = "${pkgs.callPackage ./scripts/calendar-node.nix { }}/bin/node";
                    wantedBy = lib.optional (releaseSlots == null) "multi-user.target";
                    after = [ "network-online.target" ];
                    wants = [ "network-online.target" ];
                    serviceConfig = {
                      ExecStart = "${if brokerCfg.independentReleaseRoot == null then lib.getExe brokerCfg.package else selectedBinary "comail-spaces-broker" selection} --config ${brokerConfigFile (brokerCredentialDir name) listen}";
                      LoadCredential = [ "relay-token:${toString brokerCfg.relayTokenFile}" ]
                        ++ lib.optional (brokerCfg.mailboxReplacementFile != null) "mailbox-replacements:${toString brokerCfg.mailboxReplacementFile}"
                        ++ lib.optional (brokerCfg.inboxSharedOAuthKeyFile != null) "inbox-oauth-app-key:${toString brokerCfg.inboxSharedOAuthKeyFile}"
                        ++ lib.optional brokerCfg.authority.enable "authority-token:${toString brokerCfg.authority.tokenFile}"
                        ++ lib.optional (brokerCfg.authority.submissionInboxTokenFile != null) "submission-inbox-token:${toString brokerCfg.authority.submissionInboxTokenFile}"
                        ++ lib.optional (brokerCfg.authority.submissionRelayTokenFile != null) "submission-relay-token:${toString brokerCfg.authority.submissionRelayTokenFile}"
                        ++ lib.optional brokerCfg.certificationRelay.enable "certification-relay-token:${toString brokerCfg.certificationRelay.tokenFile}"
                        ++ lib.optionals brokerCfg.authority.enable brokerAuthorityEvidenceCredentials
                        ++ lib.optionals brokerCfg.authority.enable brokerCertifiedProviderEvidenceCredentials
                        ++ lib.optionals (transitionCfg != null) [
                          "transition-previous-evidence:${toString transitionCfg.previousEvidenceFile}"
                          "transition-next-evidence:${toString transitionCfg.nextEvidenceFile}"
                        ]
                        ++ lib.optional filesCfg.enable
                          "files-inbox-assertion-key:${toString filesCfg.inboxAssertionPublicKeyFile}"
                        ++ lib.optional contactsCfg.enable
                          "contacts-inbox-assertion-key:${toString contactsCfg.inboxAssertionPublicKeyFile}"
                        ++ lib.optional calendarCfg.enable
                          "calendar-inbox-assertion-key:${toString calendarCfg.inboxAssertionPublicKeyFile}"
                        ++ lib.optional (calendarCfg.enable && !calendarCfg.perAccount)
                          "calendar-owner-token:${toString calendarCfg.ownerTokenFile}"
                        ++ lib.optional (calendarCfg.enable && calendarCfg.ownerSessionIdFile != null)
                          "calendar-owner-session:${toString calendarCfg.ownerSessionIdFile}"
                        ++ lib.optional (calendarCfg.enable && calendarCfg.membershipSessionIdFile != null)
                          "calendar-membership-session:${toString calendarCfg.membershipSessionIdFile}";
                      StateDirectory = "comail-spaces-broker";
                      StateDirectoryMode = "0700";
                      DynamicUser = true;
                      Restart = "on-failure";
                      RestartSec = "5s";
                      NoNewPrivileges = true;
                      PrivateTmp = true;
                      PrivateDevices = true;
                      ProtectSystem = "strict";
                      ProtectHome = true;
                      ProtectKernelTunables = true;
                      ProtectKernelModules = true;
                      ProtectControlGroups = true;
                      ProtectHostname = true;
                      ProtectClock = true;
                      RestrictAddressFamilies = [ "AF_INET" "AF_INET6" ]
                        ++ lib.optional (brokerCfg.privateFixture != null) "AF_UNIX";
                      RestrictSUIDSGID = true;
                      RestrictRealtime = true;
                      LockPersonality = true;
                      MemoryDenyWriteExecute = true;
                      CapabilityBoundingSet = "";
                      AmbientCapabilities = "";
                      SystemCallArchitectures = "native";
                      UMask = "0077";
                    } // lib.optionalAttrs (brokerCfg.independentReleaseRoot != null) {
                      SupplementaryGroups = [ "comail-space-host-read" ];
                    } // lib.optionalAttrs (releaseSlots != null) {
                      User = "comail-spaces-broker";
                    } // lib.optionalAttrs (transitionCfg != null) {
                      RuntimeDirectory = "comail-spaces-broker";
                      RuntimeDirectoryMode = "0700";
                      ExecStartPre = [
                        "${pkgs.coreutils}/bin/install -m 0600 ${transitionConfigFile} /run/comail-spaces-broker/provider-certificate-transition.json"
                        "${lib.getExe brokerCfg.package} --certificate-transition /run/comail-spaces-broker/provider-certificate-transition.json"
                      ];
                    };
                  };
                in {
                  comail-spaces-broker = service {
                    name = "comail-spaces-broker";
                    inherit (brokerCfg) listen;
                    selection = if releaseSlots == null then null else "${releaseSlots.selectionDirectory}/primary";
                  };
                } // lib.optionalAttrs (releaseSlots != null) {
                  comail-spaces-broker-standby = service {
                    name = "comail-spaces-broker-standby";
                    listen = "127.0.0.1:${toString releaseSlots.standbyPort}";
                    selection = "${releaseSlots.selectionDirectory}/standby";
                  };
                };
            })
          ];
        };
    };
}
