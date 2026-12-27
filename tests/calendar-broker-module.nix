{ self, nixpkgs }:
let
  lib = nixpkgs.lib;
  credentialDir = "/run/credentials/comail-spaces-broker.service";
  calendar = {
    enable = true;
    inboxIssuer = "https://inbox.example";
    inboxAssertionPublicKeyFile = "/run/keys/calendar-assertion-public-key";
    ownerDid = "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa";
    ownerPdsOrigin = "https://owner.example";
    memberDid = "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb";
    memberPdsOrigin = "https://member.example";
    returnUrl = "https://comail.at/en/calendar";
    spaceKey = "shared-calendar";
    role = "viewer";
    policyId = "calendar-policy";
    expiresAt = "2026-01-01T00:00:00Z";
    ownerProfileId = "YWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWE";
    membershipProfileId = "YmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmI";
    memberProfileId = "Y2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2M";
    ownerTokenFile = "/run/keys/calendar-owner-token";
    ownerSessionIdFile = "/run/keys/calendar-owner-session";
    membershipSessionIdFile = "/run/keys/calendar-membership-session";
  };
  evaluate = extra:
    let
      evaluated = nixpkgs.lib.nixosSystem {
        system = "x86_64-linux";
        modules = [ self.nixosModules.default ({ pkgs, ... }: {
          # Let the test host read generated configs and run the launcher
          # without building a Linux system.
          nixpkgs.overlays = [ (final: prev: {
            writeText = name: text: if builtins.elem name [ "comail-spaces-broker.json" "comail-provider-certificate-transition.json" ]
              then builtins.toFile name (builtins.unsafeDiscardStringContext text) else prev.writeText name text;
            writeShellScript = name: text: if name == "selected-comail-spaces-broker"
              then builtins.toFile name (builtins.unsafeDiscardStringContext (lib.replaceStrings [ "${final.coreutils}/bin/" ] [ "" ] text))
              else prev.writeShellScript name text;
          }) ];
          system.stateVersion = "26.11";
          services.comail-spaces-broker = {
            enable = true;
            package = pkgs.hello;
            brokerOrigin = "https://broker.example";
            relayTokenFile = "/run/keys/mail-relay";
            authority.enable = true;
            authority.tokenFile = "/run/keys/mail-authority";
          } // extra;
        }) ];
      };
      services = evaluated.config.systemd.services;
      inspect = name:
        let
          service = services.${name}.serviceConfig;
          configPath = builtins.elemAt (builtins.match ".* --config (.*)" service.ExecStart) 0;
        in {
          launcher = builtins.readFile (builtins.elemAt (builtins.match "([^ ]+) --config .*" service.ExecStart) 0);
          json = builtins.fromJSON (builtins.readFile configPath);
          credentials = service.LoadCredential;
          unit = builtins.removeAttrs service [ "ExecStart" "LoadCredential" ];
        };
    in (inspect "comail-spaces-broker") // {
      primaryWantedBy = services.comail-spaces-broker.wantedBy;
      standby = if services ? comail-spaces-broker-standby then inspect "comail-spaces-broker-standby" else null;
      assertions = builtins.filter (a: !a.assertion && lib.hasPrefix "comail-spaces-broker" a.message) evaluated.config.assertions;
    };
  releaseSlots = evaluate {
    inherit calendar;
    listen = "127.0.0.1:39096";
    independentReleaseRoot = "/var/lib/comail-releases/space-host";
    releaseSlots = {
      selectionDirectory = "/var/lib/space-host-handoff";
      standbyPort = 39097;
    };
  };
  contacts = {
    enable = true;
    actorDid = "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa";
    pdsOrigin = "https://owner.example";
    profileId = "ZGRkZGRkZGRkZGRkZGRkZGRkZGRkZGRkZGRkZGRkZGQ";
    addressBookId = "personal-address-book";
    inboxIssuer = "https://inbox.example";
    returnUrl = "https://comail.at/en/contacts";
    inboxAssertionPublicKeyFile = "/run/keys/contacts-assertion-public-key";
  };
  files = {
    enable = true;
    actorDid = contacts.actorDid;
    pdsOrigin = contacts.pdsOrigin;
    inboxIssuer = contacts.inboxIssuer;
    profileId = "ZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmY";
    returnUrl = "https://comail.at/en/files";
    inboxAssertionPublicKeyFile = "/run/keys/files-assertion-public-key";
  };
  withFiles = evaluate { inherit calendar contacts files; };
  fixedCleanupReport = evaluate { files = files // { cleanupReport = true; }; };
  qualifiedFiles = evaluate { files = files // { privateByteTransportQualified = true; }; };
  accountFiles = evaluate { files = (builtins.removeAttrs files [ "actorDid" "pdsOrigin" "profileId" ]) // { perAccount = true; hierarchyWrites = true; cleanupReport = true; }; };
  qualifications = [{ origin = "https://owner.example"; epoch = "spaces-alpha-20261015-file-personal-record-chunks-v1"; }];
  blobAccountFiles = evaluate { files = (builtins.removeAttrs files [ "actorDid" "pdsOrigin" "profileId" ]) // {
    perAccount = true;
    privateByteTransportQualified = true;
    privateByteQualifications = map (qualification: qualification // { blobWrites = true; }) qualifications;
  }; };
  qualifiedAccountFiles = evaluate { files = (builtins.removeAttrs files [ "actorDid" "pdsOrigin" "profileId" ]) // {
    perAccount = true;
    privateByteTransportQualified = true;
    privateByteQualifications = qualifications;
  }; };
  unboundAccountFiles = evaluate { files = (builtins.removeAttrs files [ "actorDid" "pdsOrigin" "profileId" ]) // {
    perAccount = true;
    privateByteTransportQualified = true;
  }; };
  staleQualification = evaluate { files = (builtins.removeAttrs files [ "actorDid" "pdsOrigin" "profileId" ]) // {
    perAccount = true;
    privateByteQualifications = [{ origin = "https://owner.example"; epoch = "stale-epoch"; }];
  }; };
  accountContacts = evaluate { contacts = (builtins.removeAttrs contacts [ "actorDid" "pdsOrigin" "profileId" "addressBookId" ]) // { perAccount = true; }; };
  reusedFiles = evaluate { inherit contacts; files = files // { inboxAssertionPublicKeyFile = contacts.inboxAssertionPublicKeyFile; }; };
  partialFiles = evaluate { files = builtins.removeAttrs files [ "profileId" ]; };
  withContacts = evaluate { inherit calendar contacts; };
  reusedContacts = evaluate { contacts = contacts // { inboxAssertionPublicKeyFile = "/run/keys/mail-relay"; }; };
  sharedContacts = evaluate { inherit calendar; contacts = contacts // { inboxAssertionPublicKeyFile = calendar.inboxAssertionPublicKeyFile; }; };
  storeContacts = evaluate { contacts = contacts // { inboxAssertionPublicKeyFile = "/nix/store/public-key"; }; };
  partialContacts = evaluate { contacts = builtins.removeAttrs contacts [ "profileId" ]; };
  disabled = evaluate { };
  empty = evaluate { authority = { enable = false; tokenFile = null; }; allowEmptyAccounts = true; };
  emptyWithoutOptIn = evaluate { authority = { enable = false; tokenFile = null; }; };
  emptyWithAuthority = evaluate { allowEmptyAccounts = true; };
  submissionTokens = evaluate {
    authority = {
      enable = true;
      tokenFile = "/run/keys/mail-authority";
      submissionInboxTokenFile = "/run/keys/submission-inbox";
      submissionRelayTokenFile = "/run/keys/submission-relay";
    };
  };
  enabled = evaluate { inherit calendar; };
	accountCalendars = evaluate { calendar = {
	  enable = true; perAccount = true;
	  inherit (calendar) inboxIssuer inboxAssertionPublicKeyFile returnUrl;
	}; };
  permanentCalendars = evaluate { calendar = {
    enable = true; perAccount = true; permanentNames = true;
    inherit (calendar) inboxIssuer inboxAssertionPublicKeyFile returnUrl;
  }; };
  inboxSettings = {
    inboxLogin = true;
    calendar = { enable = true; perAccount = true; inherit (calendar) inboxIssuer inboxAssertionPublicKeyFile returnUrl; };
    contacts = (builtins.removeAttrs contacts [ "actorDid" "pdsOrigin" "profileId" "addressBookId" ]) // { perAccount = true; };
    files = (builtins.removeAttrs files [ "actorDid" "pdsOrigin" "profileId" ]) // { perAccount = true; };
  };
  inboxLogin = evaluate inboxSettings;
  replacement = evaluate { mailboxReplacementFile = "/run/keys/mailbox-replacement-plan"; };
  sharedInbox = evaluate (inboxSettings // {
    inboxSharedOAuthKeyFile = "/run/keys/inbox-oauth-key";
    inboxSharedOAuthProviders = [ "https://pds.example" ];
  });
  missingSharedInboxKey = evaluate (inboxSettings // {
    inboxSharedOAuthProviders = [ "https://pds.example" ];
  });
  partialInboxLogin = evaluate { inboxLogin = true; inherit calendar contacts files; };
  missingInboxLogin = evaluate { inboxLogin = true; };
  fixedPermanent = evaluate { calendar = calendar // { permanentNames = true; }; };
  disabledPermanent = evaluate { calendar.permanentNames = true; };
  reused = evaluate { calendar = calendar // { ownerTokenFile = "/run/keys/mail-relay"; }; };
  reusedLiteral = evaluate { calendar = calendar // { ownerTokenFile = /run/keys/mail-relay; }; };
  duplicated = evaluate { calendar = calendar // { membershipSessionIdFile = calendar.ownerSessionIdFile; }; };
  stateSource = evaluate { calendar = calendar // { ownerTokenFile = "/var/lib/comail-spaces-broker/oauth-vault.key"; }; };
  inStore = evaluate { calendar = calendar // { ownerTokenFile = "/nix/store/synthetic-secret"; }; };
  vaultManaged = evaluate { calendar = builtins.removeAttrs calendar [ "ownerSessionIdFile" "membershipSessionIdFile" ]; };
  ownerLegacy = evaluate { calendar = calendar // { membershipSessionIdFile = null; }; };
  membershipLegacy = evaluate { calendar = calendar // { ownerSessionIdFile = null; }; };
  c = enabled.json.calendar;
  writers = evaluate { calendar = calendar // { timestampedWrites = true; }; };
  disabledWriters = evaluate { calendar.timestampedWrites = true; };
  personal = {
    spaceKey = "private-calendar";
    ownerProfileId = "ZGRkZGRkZGRkZGRkZGRkZGRkZGRkZGRkZGRkZGRkZGQ";
    memberProfileId = "ZWVlZWVlZWVlZWVlZWVlZWVlZWVlZWVlZWVlZWVlZWU";
  };
  sources = {
    ownerSourcesProfileId = "ZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmY";
    memberSourcesProfileId = "Z2dnZ2dnZ2dnZ2dnZ2dnZ2dnZ2dnZ2dnZ2dnZ2dnZ2c";
  };
  private = evaluate { calendar = calendar // { inherit personal; }; };
  withSources = evaluate { calendar = calendar // { personal = personal // sources; }; };
  explicitNull = evaluate { calendar = calendar // { personal = null; }; };
  disabledPersonal = evaluate { calendar.personal = personal // sources; };
  invalidPersonal = map (settings: evaluate { calendar = calendar // { personal = settings; }; }) [
    (personal // { inherit (sources) ownerSourcesProfileId; })
    (personal // { inherit (sources) memberSourcesProfileId; })
    (personal // { memberProfileId = personal.ownerProfileId; })
    (personal // { ownerProfileId = calendar.ownerProfileId; })
    (personal // sources // { ownerSourcesProfileId = personal.ownerProfileId; })
    (personal // sources // { memberSourcesProfileId = calendar.membershipProfileId; })
    (personal // sources // { memberSourcesProfileId = sources.ownerSourcesProfileId; })
  ];
  expectedCredentials = [
    "relay-token:/run/keys/mail-relay"
    "authority-token:/run/keys/mail-authority"
    "calendar-owner-token:/run/keys/calendar-owner-token"
    "calendar-inbox-assertion-key:/run/keys/calendar-assertion-public-key"
    "calendar-owner-session:/run/keys/calendar-owner-session"
    "calendar-membership-session:/run/keys/calendar-membership-session"
  ];
  transition = {
    origin = "https://pds.example.com";
    previousEvidenceFile = "/run/keys/previous-provider-report";
    previousCertificateSha256 = lib.concatStrings (lib.replicate 64 "a");
    nextEvidenceFile = "/run/keys/next-provider-report";
    nextCertificateSha256 = lib.concatStrings (lib.replicate 64 "b");
    direction = "forward";
  };
  transitionCase = extra: evaluate ({
    package = self.packages.x86_64-linux.comail-spaces-broker;
    independentReleaseRoot = "/var/lib/comail-releases/space-host";
    certifiedProviders = [{
      inherit (transition) origin;
      authorityEvidenceFile = transition.nextEvidenceFile;
      authorityCertificateSha256 = transition.nextCertificateSha256;
    }];
    certificateTransition = transition;
  } // extra);
  transitionForward = transitionCase { };
  transitionRollback = transitionCase {
    certificateTransition = transition // { direction = "rollback"; };
    certifiedProviders = [{
      inherit (transition) origin;
      authorityEvidenceFile = transition.previousEvidenceFile;
      authorityCertificateSha256 = transition.previousCertificateSha256;
    }];
  };
  transitionWrongPin = transitionCase {
    certificateTransition = transition // { direction = "rollback"; };
  };
  transitionOldHelper = transitionCase { package = nixpkgs.legacyPackages.x86_64-linux.hello; };
  transitionPlanPath = builtins.elemAt (builtins.match ".*install -m 0600 ([^ ]+) .*" (builtins.head transitionForward.unit.ExecStartPre)) 0;
  transitionPlan = builtins.fromJSON (builtins.readFile transitionPlanPath);
in
assert transitionForward.assertions == [ ] && transitionRollback.assertions == [ ];
assert transitionWrongPin.assertions != [ ] && transitionOldHelper.assertions != [ ];
assert transitionPlan.direction == "forward";
assert transitionPlan.previousEvidenceFile == "${credentialDir}/transition-previous-evidence";
assert transitionPlan.nextEvidenceFile == "${credentialDir}/transition-next-evidence";
assert transitionPlan.previousCertificateSha256 == transition.previousCertificateSha256;
assert transitionPlan.nextCertificateSha256 == transition.nextCertificateSha256;
assert builtins.elemAt transitionForward.unit.ExecStartPre 1 == builtins.elemAt transitionRollback.unit.ExecStartPre 1;
assert lib.hasInfix "comail-spaces-broker --certificate-transition /run/comail-spaces-broker/provider-certificate-transition.json" (builtins.elemAt transitionForward.unit.ExecStartPre 1);
assert transitionForward.unit.RuntimeDirectoryMode == "0700";
assert (disabled.unit.ExecStartPre or [ ]) == [ ];
assert !disabled.json.inboxLoginEnabled;
assert !(disabled.json ? submissionInboxTokenFile) && !(disabled.json ? submissionRelayTokenFile);
assert submissionTokens.json.submissionInboxTokenFile == "${credentialDir}/submission-inbox-token";
assert submissionTokens.json.submissionRelayTokenFile == "${credentialDir}/submission-relay-token";
assert builtins.elem "submission-inbox-token:/run/keys/submission-inbox" submissionTokens.credentials;
assert builtins.elem "submission-relay-token:/run/keys/submission-relay" submissionTokens.credentials;
assert inboxLogin.json.inboxLoginEnabled && inboxLogin.assertions == [ ];
assert !(inboxLogin.json ? mailboxReplacementFile);
assert replacement.json.mailboxReplacementFile == "${credentialDir}/mailbox-replacements";
assert builtins.elem "mailbox-replacements:/run/keys/mailbox-replacement-plan" replacement.credentials;
assert !(inboxLogin.json ? inboxSharedOAuthKeyFile);
assert sharedInbox.assertions == [ ];
assert sharedInbox.json.inboxSharedOAuthKeyFile == "/run/credentials/comail-spaces-broker.service/inbox-oauth-app-key";
assert sharedInbox.json.inboxSharedOAuthProviders == [ "https://pds.example" ];
assert builtins.elem "inbox-oauth-app-key:/run/keys/inbox-oauth-key" sharedInbox.credentials;
assert missingSharedInboxKey.assertions != [ ];
assert partialInboxLogin.assertions != [ ] && missingInboxLogin.assertions != [ ];
assert !(disabled.json ? files);
assert withFiles.assertions == [ ];
assert !withFiles.json.files.privateByteTransportQualified;
assert qualifiedFiles.json.files.privateByteTransportQualified;
assert qualifiedAccountFiles.assertions == [ ];
assert qualifiedAccountFiles.json.files.privateByteQualifications == qualifications;
assert blobAccountFiles.assertions == [ ];
assert blobAccountFiles.json.files.privateByteQualifications == map (qualification: qualification // { blobWrites = true; }) qualifications;
assert unboundAccountFiles.assertions != [ ] && fixedCleanupReport.assertions != [ ];
assert staleQualification.assertions != [ ];
assert !(accountFiles.json.files ? privateByteQualifications);
assert accountFiles.assertions == [ ] && accountContacts.assertions == [ ];
assert accountFiles.json.files.perAccount && accountFiles.json.files.hierarchyWrites;
assert accountFiles.json.files.cleanupLedgerFile == "/var/lib/comail-spaces-broker/files-cleanup.db";
assert !(qualifiedAccountFiles.json.files ? cleanupLedgerFile);
assert accountContacts.json.contacts.perAccount;
assert !(accountFiles.json.files ? actorDid) && !(accountContacts.json.contacts ? actorDid);
assert !(accountFiles.json.files ? profileId) && !(accountContacts.json.contacts ? profileId);
assert !(withFiles.json.files ? hierarchyWrites);
assert withFiles.json.files.epoch == "spaces-alpha-20261015-file-personal-record-chunks-v1";
assert withFiles.json.files.spaceKey == "private";
assert withFiles.json.files.vaultFile == "/var/lib/comail-spaces-broker/files.vault";
assert withFiles.json.files.inboxAssertionPublicKeyFile == "${credentialDir}/files-inbox-assertion-key";
assert builtins.elem "files-inbox-assertion-key:/run/keys/files-assertion-public-key" withFiles.credentials;
assert reusedFiles.assertions != [ ] && partialFiles.assertions != [ ];
assert !(disabled.json ? contacts);
assert withContacts.assertions == [ ];
assert withContacts.json.contacts.enabled;
assert withContacts.json.contacts.epoch == "spaces-alpha-20261015-personal-contacts-v1-jscontact-rfc9553";
assert withContacts.json.contacts.spaceKey == "personal";
assert withContacts.json.contacts.actorDid == contacts.actorDid;
assert withContacts.json.contacts.returnUrl == contacts.returnUrl;
assert withContacts.json.contacts.vaultFile == "/var/lib/comail-spaces-broker/contacts.vault";
assert withContacts.json.contacts.vaultKeyFile == "/var/lib/comail-spaces-broker/contacts-vault.key";
assert withContacts.json.contacts.inboxAssertionPublicKeyFile == "${credentialDir}/contacts-inbox-assertion-key";
assert !(withContacts.json.contacts ? sessionIdFile);
assert builtins.elem "contacts-inbox-assertion-key:/run/keys/contacts-assertion-public-key" withContacts.credentials;
assert reusedContacts.assertions != [ ];
assert sharedContacts.assertions != [ ];
assert storeContacts.assertions != [ ];
assert partialContacts.assertions != [ ];
assert !(disabled.json ? calendar);
assert accountCalendars.assertions == [ ];
assert accountCalendars.json.calendar.perAccount;
assert !(accountCalendars.json.calendar ? permanentNames) && !(c ? permanentNames);
assert permanentCalendars.assertions == [ ];
assert permanentCalendars.json.calendar.permanentNames;
assert permanentCalendars.json.calendar.epoch == accountCalendars.json.calendar.epoch;
assert permanentCalendars.credentials == accountCalendars.credentials;
assert fixedPermanent.assertions != [ ];
assert disabledPermanent.assertions != [ ];
assert !(accountCalendars.json.calendar ? ownerDid) && !(accountCalendars.json.calendar ? memberDid);
assert !(accountCalendars.json.calendar ? ownerTokenFile);
assert accountCalendars.credentials == [ "relay-token:/run/keys/mail-relay" "authority-token:/run/keys/mail-authority" "calendar-inbox-assertion-key:/run/keys/calendar-assertion-public-key" ];
assert disabled.credentials == [ "relay-token:/run/keys/mail-relay" "authority-token:/run/keys/mail-authority" ];
assert disabled.assertions == [ ];
assert !(disabled.json ? allowEmptyAccounts);
assert empty.assertions == [ ] && empty.json.allowEmptyAccounts && empty.json.accounts == [ ];
assert emptyWithoutOptIn.assertions != [ ] && emptyWithAuthority.assertions != [ ];
assert c.enabled && c.epoch == "spaces-alpha-20261001-calendar-prototype-v1";
assert !c.timestampedWrites;
assert writers.json.calendar.timestampedWrites;
assert writers.assertions == [ ];
assert !(disabledWriters.json ? calendar);
assert c.ownerDid == calendar.ownerDid && c.memberDid == calendar.memberDid;
assert c.spaceKey == calendar.spaceKey && c.role == "viewer" && c.policyId == "calendar-policy";
assert c.ownerProfileId == calendar.ownerProfileId && c.membershipProfileId == calendar.membershipProfileId && c.memberProfileId == calendar.memberProfileId;
assert c.ownerTokenFile == "${credentialDir}/calendar-owner-token";
assert c.inboxAssertionPublicKeyFile == "${credentialDir}/calendar-inbox-assertion-key";
assert c.ownerSessionIdFile == "${credentialDir}/calendar-owner-session";
assert c.membershipSessionIdFile == "${credentialDir}/calendar-membership-session";
assert c.vaultFile == "/var/lib/comail-spaces-broker/calendar.vault";
assert c.vaultKeyFile == "/var/lib/comail-spaces-broker/calendar-vault.key";
assert c.vaultFile != enabled.json.vaultFile && c.vaultKeyFile != enabled.json.vaultKeyFile;
assert lib.sort builtins.lessThan enabled.credentials == lib.sort builtins.lessThan expectedCredentials;
assert enabled.assertions == [ ];
assert reused.assertions != [ ];
assert reusedLiteral.assertions != [ ];
assert inStore.assertions != [ ];
assert duplicated.assertions != [ ];
assert stateSource.assertions != [ ];
assert !(vaultManaged.json.calendar ? ownerSessionIdFile) && !(vaultManaged.json.calendar ? membershipSessionIdFile);
assert vaultManaged.credentials == lib.filter (c: !lib.hasPrefix "calendar-owner-session:" c && !lib.hasPrefix "calendar-membership-session:" c) enabled.credentials;
assert vaultManaged.assertions == [ ];
assert vaultManaged.unit == enabled.unit && ownerLegacy.unit == enabled.unit && membershipLegacy.unit == enabled.unit;
assert ownerLegacy.json.calendar.ownerSessionIdFile == c.ownerSessionIdFile && !(ownerLegacy.json.calendar ? membershipSessionIdFile);
assert ownerLegacy.credentials == lib.filter (c: !lib.hasPrefix "calendar-membership-session:" c) enabled.credentials;
assert membershipLegacy.json.calendar.membershipSessionIdFile == c.membershipSessionIdFile && !(membershipLegacy.json.calendar ? ownerSessionIdFile);
assert membershipLegacy.credentials == lib.filter (c: !lib.hasPrefix "calendar-owner-session:" c) enabled.credentials;
assert ownerLegacy.assertions == [ ] && membershipLegacy.assertions == [ ];
assert builtins.removeAttrs vaultManaged.json.calendar [ "ownerSessionIdFile" "membershipSessionIdFile" ] == builtins.removeAttrs c [ "ownerSessionIdFile" "membershipSessionIdFile" ];
assert !(c ? personal);
assert explicitNull.json == enabled.json;
assert disabledPersonal.json == disabled.json;
assert private.json.calendar.personal == (personal // { epoch = "spaces-alpha-20261001-calendar-personal-prototype-v1"; });
assert withSources.json.calendar.personal == (private.json.calendar.personal // sources);
assert private.credentials == enabled.credentials && withSources.credentials == enabled.credentials;
assert builtins.removeAttrs private.json [ "calendar" ] == builtins.removeAttrs enabled.json [ "calendar" ];
assert private.assertions == [ ] && withSources.assertions == [ ];
assert lib.all (result: result.assertions != [ ]) invalidPersonal;
assert disabled.standby == null;
assert releaseSlots.assertions == [ ];
assert releaseSlots.primaryWantedBy == [ ];
assert releaseSlots.json.listen == "127.0.0.1:39096";
assert releaseSlots.standby.json.listen == "127.0.0.1:39097";
assert releaseSlots.unit.User == "comail-spaces-broker" && releaseSlots.standby.unit == releaseSlots.unit;
assert releaseSlots.standby.credentials == releaseSlots.credentials;
assert releaseSlots.standby.json.vaultFile == releaseSlots.json.vaultFile;
assert releaseSlots.standby.json.vaultKeyFile == releaseSlots.json.vaultKeyFile;
assert releaseSlots.standby.json.calendar.inboxAssertionPublicKeyFile == "/run/credentials/comail-spaces-broker-standby.service/calendar-inbox-assertion-key";
assert lib.hasInfix "/var/lib/space-host-handoff/primary" releaseSlots.launcher;
assert lib.hasInfix "/var/lib/space-host-handoff/standby" releaseSlots.standby.launcher;
{
  inherit (enabled) json;
  inherit (evaluate { independentReleaseRoot = ''"$(pwd -P)"''; }) launcher;
  filesJson = withFiles.json;
  contactsJson = withContacts.json;
  disabledJson = disabled.json;
  accountJson = accountCalendars.json;
  inboxLoginJson = inboxLogin.json;
  permanentJson = permanentCalendars.json;
  invalidPermanentJson = fixedPermanent.json;
  writerJson = writers.json;
  vaultManagedJson = vaultManaged.json;
  ownerLegacyJson = ownerLegacy.json;
  membershipLegacyJson = membershipLegacy.json;
  personalJson = private.json;
  sourcesJson = withSources.json;
  invalidPersonalJson = map (result: result.json) invalidPersonal;
  passed = true;
}
