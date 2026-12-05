{ lib, stdenv, stdenvNoCC, fetchurl, autoPatchelfHook, python3 }:
let
  release = {
    x86_64-linux = {
      arch = "x64";
      hash = "6170b2d474e1c626f43cff3adc118df9fe3b573258a4fc3d850c8dbc6b079bbd";
    };
    aarch64-linux = {
      arch = "arm64";
      hash = "42aa04922591ee5d4dbc7740d452621acf28508239daa512f5ee8c47ee224fdb";
    };
  }.${stdenv.hostPlatform.system};
in
stdenvNoCC.mkDerivation rec {
  pname = "nodejs-security";
  version = "26.12.1";
  src = fetchurl {
    url = "https://nodejs.org/dist/v${version}/node-v${version}-linux-${release.arch}.tar.xz";
    sha256 = release.hash;
  };
  nativeBuildInputs = [ autoPatchelfHook ];
  buildInputs = [ stdenv.cc.cc.lib stdenv.cc.libc ];
  dontConfigure = true;
  dontBuild = true;
  dontStrip = true;
  passthru.python = python3;
  installPhase = ''
    mkdir -p "$out"
    cp -R . "$out/"
  '';
  postFixup = ''
    HOST_PATH="$out/bin:$HOST_PATH" patchShebangs --host "$out"
  '';
  doInstallCheck = true;
  installCheckPhase = ''
    test "$("$out/bin/node" --version)" = "v${version}"
    "$out/bin/npm" --version
  '';
  meta = {
    description = "Official Node.js release with its bundled security dependencies";
    homepage = "https://nodejs.org";
    license = lib.licenses.mit;
    platforms = [ "x86_64-linux" "aarch64-linux" ];
    mainProgram = "node";
  };
}
