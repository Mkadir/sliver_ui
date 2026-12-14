package sliverfork

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestApplyBrandingDryRun(t *testing.T) {
	root := writeTree(t, map[string]string{
		"go.mod":       "module github.com/bishopfox/sliver\n\ngo 1.22\n",
		"implant/a.go": "package implant\nimport \"github.com/bishopfox/sliver/protobuf/sliverpb\"\nconst s = \"bishopfox\"\n",
	})
	rep, err := Apply(Options{Root: root, NewModule: "github.com/labhost/implant", Branding: true, DryRun: true})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Files == 0 || rep.Hits["github.com/bishopfox/sliver"] == 0 {
		t.Fatalf("expected branding hits: %+v", rep)
	}
	raw, _ := os.ReadFile(filepath.Join(root, "implant/a.go"))
	if !strings.Contains(string(raw), "bishopfox") {
		t.Fatal("dry-run must not write")
	}
}

func TestApplyBrandingWrites(t *testing.T) {
	root := writeTree(t, map[string]string{
		"go.mod":       "module github.com/bishopfox/sliver\n\ngo 1.22\n",
		"implant/a.go": "package implant\nimport \"github.com/bishopfox/sliver/protobuf/sliverpb\"\n",
	})
	rep, err := Apply(Options{Root: root, NewModule: "github.com/labhost/implant", Branding: true, DryRun: false})
	if err != nil {
		t.Fatal(err)
	}
	if rep.NeedsUIBuild {
		t.Fatal("branding-only must not require UI rebuild")
	}
	mod, _ := os.ReadFile(filepath.Join(root, "go.mod"))
	if !strings.Contains(string(mod), "github.com/labhost/implant") {
		t.Fatalf("go.mod = %s", mod)
	}
	if strings.Contains(string(mod), "bishopfox") {
		t.Fatal("stock module still in go.mod")
	}
}

func TestApplyProtoSameLength(t *testing.T) {
	root := writeTree(t, map[string]string{
		"go.mod":        "module github.com/bishopfox/sliver\n\ngo 1.22\n",
		"protobuf/x.go": "package sliverpb\nfunc GetJitter() {}\nconst ScreenshotReq = 1\n",
	})
	rep, err := Apply(Options{Root: root, Proto: true, DryRun: false, Seed: []byte("seed")})
	if err != nil {
		t.Fatal(err)
	}
	if !rep.NeedsUIBuild {
		t.Fatal("proto rewrite requires UI rebuild")
	}
	raw, _ := os.ReadFile(filepath.Join(root, "protobuf/x.go"))
	s := string(raw)
	if strings.Contains(s, "GetJitter") || strings.Contains(s, "ScreenshotReq") {
		t.Fatalf("proto names still present: %s", s)
	}
	if !strings.Contains(s, "package sliverpb") {
		t.Fatal("package sliverpb must stay (import path)")
	}
	if !strings.Contains(s, "package ") {
		t.Fatal("package line missing")
	}
}

func TestApplyGeneratorPatches(t *testing.T) {
	root := writeTree(t, map[string]string{
		"go.mod":                              "module github.com/bishopfox/sliver\n\ngo 1.22\n",
		"server/generate/donut.go":            "\tdefaultDonutBypass   = wasmdonut.DonutBypassContinue\n",
		"client/command/generate/commands.go": `f.StringP("exports", "v", "StartW,VoidFunc,DllInstall,DllRegisterServer,DllUnregisterServer", "x")` + "\n",
		"implant/sliver/runner/runner.go": "if transports.GetMaxConnectionErrors() < connectionErrors {\n" +
			"\tpivots.RestartAllListeners(connection.Send)\n" +
			"\tdefer pivots.StopAllListeners()\n" +
			"\t\tPeerID:            pivots.MyPeerID,\n" +
			"\t\"github.com/bishopfox/sliver/implant/sliver/pivots\"\n",
		"server/rpc/rpc-generate.go": "\tif len(config.Exports) == 0 {\n\t\tconfig.Exports = []string{\"StartW\"}\n\t}\n\tif len(profile.Config.Exports) == 0 {\n\t\tprofile.Config.Exports = []string{\"StartW\"}\n\t}\n" +
			"\t} else if err := util.AllowedName(name); err != nil {\n",
		"server/generate/binaries.go": "\t\tnewImportPrefix := path.Join(modResult.NewModule, \"runc\", \"cgroup\")\n" +
			"\t\tbuildLog.Infof(\"Renamed imports (%d files updated)\", importResult.FilesUpdated)\n" +
			strings.Repeat("\tldflags := []string{\"\"} // Garble will automatically add \"-s -w -buildid=\"\n", 5),
		"server/gogo/go.go":                                          "\tgarbleFlags := []string{\"-seed=random\", \"-literals\", \"-tiny\"}\n",
		"implant/sliver/extension/wasm.go":                           "//go:build linux\n\npackage extension\n\nimport \"github.com/tetratelabs/wazero\"\n\nvar _ wazero.Runtime\n",
		"implant/sliver/shell/ssh/ssh.go":                            "package ssh\n\nimport (\n\t\"github.com/yiya1989/sshkrb5/krb5forssh\"\n\t\"golang.org/x/crypto/ssh\"\n)\n\nvar _ = krb5forssh.NewKrb5InitiatorClient\nvar _ ssh.Client\n\nfunc RunSSHCommand(host string, port uint16, username string, password string, privKey []byte, krb5conf string, keytab []byte, realm string, command string) (string, string, error) {\n\treturn \"\", \"\", nil\n}\n",
		"server/certs/ca.go":                                         `GenerateCertificateAuthority(OperatorCA, "operators")` + "\n",
		"implant/sliver/screen/screenshot_windows.go":                "package screen\n\nimport screen \"github.com/kbinani/screenshot\"\n\nvar _ = screen.NumActiveDisplays\n",
		"implant/sliver/screen/screenshot_linux.go":                  "package screen\n\nimport screen \"github.com/kbinani/screenshot\"\n\nvar _ = screen.NumActiveDisplays\n",
		"implant/sliver/taskrunner/dotnet_windows.go":                "package taskrunner\n\nimport clr \"github.com/Ne0nd0g/go-clr\"\n\nvar _ clr.MethodInfo\n",
		"implant/sliver/extension/extension_windows.go":              "package extension\n\nimport \"github.com/moloch--/memmod\"\n\nvar _ memmod.Module\n",
		"implant/sliver/extension/extension_darwin.go":               "package extension\n\nimport \"github.com/Binject/universal\"\n\nvar _ universal.Library\n",
		"implant/sliver/handlers/tunnel_handlers/socks_handler.go":   "package tunnel_handlers\n\nimport \"github.com/things-go/go-socks5\"\n\nvar _ = socks5.NewServer\n",
		"implant/sliver/handlers/tunnel_handlers/portfwd_handler.go": "package tunnel_handlers\n",
		"implant/sliver/handlers/tun-rportfwd.go":                    "package handlers\n\nimport \"github.com/bishopfox/sliver/implant/sliver/rportfwd\"\n\nvar _ = rportfwd.NewTunnelID\n",
		"implant/sliver/handlers/pivot-handlers.go":                  "package handlers\n\nimport \"github.com/bishopfox/sliver/implant/sliver/pivots\"\n\nvar _ = pivots.GetListeners\n",
		"server/transport/mtls.go":                                   `tlsConfig := getOperatorServerTLSConfig("multiplayer")` + "\n",
		"server/transport/tailscale.go":                              `tlsConfig := getOperatorServerTLSConfig("multiplayer")` + "\n",
		"client/command/exec/commands.go": "f.StringP(\"process\", \"p\", \"notepad.exe\", \"hosting process to inject into\")\n" +
			"f.StringP(\"process\", \"n\", `c:\\windows\\system32\\notepad.exe`, \"Process to inject into when running in interactive mode\")\n" +
			"f.StringP(\"process\", \"p\", `c:\\windows\\system32\\notepad.exe`, \"Path to process to host the shellcode\")\n",
		"client/command/alias/load.go": "windowsDefaultHostProc = `c:\\windows\\system32\\notepad.exe`\n",
	})
	rep, err := Apply(Options{Root: root, Generator: true, DryRun: false})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Hits["donut-bypass-none"] < 1 || rep.Hits["exports-startw-only"] < 1 || rep.Hits["inline-max-errors"] < 1 {
		t.Fatalf("hits = %+v", rep.Hits)
	}
	if rep.Hits["rpc-polymorph-generate"] < 1 || rep.Hits["random-import-disguise"] < 1 || rep.Hits["polymorph.go"] < 1 {
		t.Fatalf("polymorph hits = %+v", rep.Hits)
	}
	if rep.Hits["polymorph-descriptor-hex"] != 1 {
		t.Fatalf("polymorph-descriptor-hex hits = %d (hits=%+v)", rep.Hits["polymorph-descriptor-hex"], rep.Hits)
	}
	// Upstream v1.7.3 validated the empty local `name` in GenerateStage; named
	// stages (stage-0 delivery) failed with "name cannot be blank".
	if rep.Hits["stage-name-check"] != 1 {
		t.Fatalf("stage-name-check hits = %d (hits=%+v)", rep.Hits["stage-name-check"], rep.Hits)
	}
	morphedRPC, err := os.ReadFile(filepath.Join(root, "server/rpc/rpc-generate.go"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(morphedRPC), "util.AllowedName(req.Name)") {
		t.Fatalf("rpc-generate.go stage name check not fixed:\n%s", morphedRPC)
	}
	morphedBinaries, _ := os.ReadFile(filepath.Join(root, "server/generate/binaries.go"))
	if !strings.Contains(string(morphedBinaries), "rewriteDescriptorModule(sliverPkgDir, modResult.OldModule, modResult.NewModule)") {
		t.Fatalf("binaries.go missing descriptor rewrite:\n%s", morphedBinaries)
	}
	if rep.Hits["ca-cn-workgroup"] < 1 || rep.Hits["mtls-cn-application"] < 1 || rep.Hits["tailscale-cn-application"] < 1 {
		t.Fatalf("tls ioc hits = %+v", rep.Hits)
	}
	if rep.Hits["exec-host-notepad"] < 1 || rep.Hits["exec-host-notepad-path"] < 1 || rep.Hits["alias-windows-host"] < 1 {
		t.Fatalf("post-ex host hits = %+v", rep.Hits)
	}
	// Implant-size patches: all five plain `go build` call sites get "-s -w".
	if rep.Hits["strip-without-garble"] != 5 {
		t.Fatalf("strip-without-garble hits = %d, want 5", rep.Hits["strip-without-garble"])
	}
	if rep.Hits["garble-tiny-no-literals"] != 1 {
		t.Fatalf("garble-tiny-no-literals hits = %d, want 1", rep.Hits["garble-tiny-no-literals"])
	}
	sizeBinaries, _ := os.ReadFile(filepath.Join(root, "server/generate/binaries.go"))
	// -buildid= keeps the Go build ID out of the implant (a stable cluster key).
	// One argv element: gogo appends each ldflags slice element separately.
	if got := strings.Count(string(sizeBinaries), `ldflags := []string{"-s -w -buildid="}`); got != 5 {
		t.Fatalf("stripped ldflags = %d, want 5 (-s -w -buildid=):\n%s", got, sizeBinaries)
	}
	// The upgrade entry must not fire on a fresh tree (nothing to upgrade).
	if n := rep.Hits["strip-buildid-empty"]; n != 0 {
		t.Fatalf("strip-buildid-empty fired %d times on a stock tree", n)
	}
	sizeGogo, _ := os.ReadFile(filepath.Join(root, "server/gogo/go.go"))
	if strings.Contains(string(sizeGogo), `"-literals"`) {
		t.Fatalf("garble still uses -literals: %s", sizeGogo)
	}
	if !strings.Contains(string(sizeGogo), `"-tiny"`) {
		t.Fatalf("garble lost -tiny: %s", sizeGogo)
	}
	// Trim stub: wazero must be gone from the implant extension package.
	if rep.Hits["trim-wasm"] != 1 {
		t.Fatalf("trim-wasm hits = %d, want 1 (hits=%+v)", rep.Hits["trim-wasm"], rep.Hits)
	}
	wasmTrim, _ := os.ReadFile(filepath.Join(root, "implant/sliver/extension/wasm.go"))
	if strings.Contains(string(wasmTrim), "tetratelabs/wazero") {
		t.Fatalf("wasm.go still imports wazero:\n%s", wasmTrim)
	}
	if !strings.Contains(string(wasmTrim), "wasm extensions are disabled") {
		t.Fatalf("wasm.go is not the trim stub:\n%s", wasmTrim)
	}
	// SSH/Kerberos trim.
	if rep.Hits["trim-ssh"] != 1 {
		t.Fatalf("trim-ssh hits = %d, want 1 (hits=%+v)", rep.Hits["trim-ssh"], rep.Hits)
	}
	sshTrim, _ := os.ReadFile(filepath.Join(root, "implant/sliver/shell/ssh/ssh.go"))
	if strings.Contains(string(sshTrim), "sshkrb5") || strings.Contains(string(sshTrim), "golang.org/x/crypto/ssh") {
		t.Fatalf("ssh.go still imports the ssh stack:\n%s", sshTrim)
	}
	if !strings.Contains(string(sshTrim), "ssh is disabled") {
		t.Fatalf("ssh.go is not the trim stub:\n%s", sshTrim)
	}
	// Screenshot / assembly / in-memory extension trims.
	for _, id := range []string{"trim-screenshot-win", "trim-screenshot-linux", "trim-assembly", "trim-extension-win", "trim-extension-darwin", "trim-tunnels-socks", "trim-tunnels-portfwd", "trim-tunnels-rportfwd", "trim-pivots"} {
		if rep.Hits[id] != 1 {
			t.Fatalf("%s hits = %d, want 1 (hits=%+v)", id, rep.Hits[id], rep.Hits)
		}
	}
	socksTrim, _ := os.ReadFile(filepath.Join(root, "implant/sliver/handlers/tunnel_handlers/socks_handler.go"))
	if strings.Contains(string(socksTrim), "go-socks5") {
		t.Fatalf("socks_handler.go still imports the SOCKS5 server:\n%s", socksTrim)
	}
	// Runner-side pivots removal (last reference to the pivots package).
	for _, id := range []string{"trim-pivots-runner-restart", "trim-pivots-runner-stop", "trim-pivots-runner-peerid", "trim-pivots-runner-import"} {
		if rep.Hits[id] != 1 {
			t.Fatalf("%s hits = %d, want 1 (hits=%+v)", id, rep.Hits[id], rep.Hits)
		}
	}
	runTrim, _ := os.ReadFile(filepath.Join(root, "implant/sliver/runner/runner.go"))
	if strings.Contains(string(runTrim), "sliver/pivots") || strings.Contains(string(runTrim), "pivots.") {
		t.Fatalf("runner.go still references pivots:\n%s", runTrim)
	}
	dotnet, _ := os.ReadFile(filepath.Join(root, "implant/sliver/taskrunner/dotnet_windows.go"))
	if strings.Contains(string(dotnet), "go-clr") {
		t.Fatalf("dotnet_windows.go still imports go-clr:\n%s", dotnet)
	}
	if !strings.Contains(string(dotnet), "execute-assembly") {
		t.Fatalf("dotnet_windows.go is not the trim stub:\n%s", dotnet)
	}
	donut, _ := os.ReadFile(filepath.Join(root, "server/generate/donut.go"))
	if !strings.Contains(string(donut), "defaultDonutBypass   = 1") {
		t.Fatalf("donut.go = %s", donut)
	}
	run, _ := os.ReadFile(filepath.Join(root, "implant/sliver/runner/runner.go"))
	if strings.Contains(string(run), "GetMaxConnectionErrors()") {
		t.Fatal("call site still present")
	}
	if !strings.Contains(string(run), "{{.Config.MaxConnectionErrors}}") {
		t.Fatalf("runner.go = %s", run)
	}
	execCmd, _ := os.ReadFile(filepath.Join(root, "client/command/exec/commands.go"))
	if strings.Contains(string(execCmd), "notepad.exe") {
		t.Fatalf("exec commands still default notepad: %s", execCmd)
	}
	if !strings.Contains(string(execCmd), "RuntimeBroker.exe") {
		t.Fatalf("exec commands.go = %s", execCmd)
	}
	aliasLoad, _ := os.ReadFile(filepath.Join(root, "client/command/alias/load.go"))
	if strings.Contains(string(aliasLoad), "notepad.exe") {
		t.Fatalf("alias load still default notepad: %s", aliasLoad)
	}
}

// Polymorph keeps the per-build randomization (module path + export) but must
// not force garble: that is the operator's explicit choice and garble OOMs on
// small hosts while "-literals" grows the binary.
func TestPolymorphEmbedKeepsRandomizationWithoutGarble(t *testing.T) {
	if bytes.Contains(polymorphGo, []byte("ObfuscateSymbols = true")) {
		t.Fatal("embedded polymorph.go must not force garble; the UI toggle decides")
	}
	for _, want := range []string{"config.GoPackage", "config.Exports", "randomPathSeg", "rewriteDescriptorModule", "randomIdent(7)", "exportsUnset"} {
		if !bytes.Contains(polymorphGo, []byte(want)) {
			t.Fatalf("embedded polymorph.go lost %q", want)
		}
	}
	// The descriptor rewrite is only safe when both module paths are the same
	// byte length, which is why polymorph emits github.com/<8>/<7> (26 bytes).
	if bytes.Contains(polymorphGo, []byte(`fmt.Sprintf("github.com/%s/%s", randomIdent(8), randomIdent(8))`)) {
		t.Fatal("polymorph module path must stay 26 bytes (stock length)")
	}
}

// Trim stubs must be idempotent (make sliver-server reruns) and dry-run safe.
func TestGeneratorStubIdempotentAndDryRun(t *testing.T) {
	upstream := "//go:build linux\n\npackage extension\n\nimport \"github.com/tetratelabs/wazero\"\n"
	root := writeTree(t, map[string]string{
		"go.mod":                           "module github.com/bishopfox/sliver\n\ngo 1.22\n",
		"implant/sliver/extension/wasm.go": upstream,
	})

	rep, err := Apply(Options{Root: root, Generator: true, DryRun: true})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Hits["trim-wasm"] != 1 {
		t.Fatalf("dry-run hits = %+v", rep.Hits)
	}
	raw, _ := os.ReadFile(filepath.Join(root, "implant/sliver/extension/wasm.go"))
	if string(raw) != upstream {
		t.Fatal("dry-run must not write the stub")
	}

	if _, err := Apply(Options{Root: root, Generator: true}); err != nil {
		t.Fatal(err)
	}
	rep2, err := Apply(Options{Root: root, Generator: true})
	if err != nil {
		t.Fatal(err)
	}
	if rep2.Hits["trim-wasm"] != 0 || rep2.Hits["trim-wasm(already)"] != 1 {
		t.Fatalf("re-apply hits = %+v, want already", rep2.Hits)
	}
}

func TestApplyProtoPkgRenamesProtoFile(t *testing.T) {
	// protoc-gen-go derives identifiers from the .proto file name and stores the
	// name inside the descriptor. Both keep the literal "sliver", so the file has
	// to be renamed with a same-length stem.
	hexName := make([]string, 0, len("sliver.proto"))
	for _, b := range []byte("sliver.proto") {
		hexName = append(hexName, fmt.Sprintf("0x%02x", b))
	}
	pb := "// Code generated by protoc-gen-go. DO NOT EDIT.\n" +
		"// source: sliverpb/sliver.proto\n\n" +
		"package sliverpb\n\n" +
		"var File_sliverpb_sliver_proto protoreflect.FileDescriptor\n\n" +
		"var file_sliverpb_sliver_proto_rawDesc = []byte{\n\t" + strings.Join(hexName, ", ") + ",\n}\n\n" +
		"func init() { file_sliverpb_sliver_proto_init() }\n" +
		"func file_sliverpb_sliver_proto_init() { _ = file_sliverpb_sliver_proto_rawDesc }\n"
	root := writeTree(t, map[string]string{
		"go.mod":                         "module github.com/bishopfox/sliver\n\ngo 1.22\n",
		"protobuf/sliverpb/sliver.proto": "syntax = \"proto3\";\npackage sliverpb;\n",
		"protobuf/sliverpb/sliver.pb.go": pb,
		"protobuf/sliverpb/constants.go": "package sliverpb\n",
		"implant/vendor/github.com/bishopfox/sliver/protobuf/sliverpb/sliver.pb.go": pb,
	})
	seed := []byte("seed")
	stem := string(protoFileStemMorphed(seed))
	if len(stem) != len(protoFileStem) {
		t.Fatalf("morphed stem %q must keep the stock length", stem)
	}
	pkg := string(morphIdent([]byte("sliverpb"), seed))
	rep, err := Apply(Options{Root: root, Proto: true, ProtoPkg: true, Seed: seed})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Hits["file:sliver.proto"] != 1 || rep.Hits["file:sliver.pb.go"] != 2 {
		t.Fatalf("file rename hits = %+v", rep.Hits)
	}
	for _, rel := range []string{
		"protobuf/" + pkg + "/" + stem + ".proto",
		"protobuf/" + pkg + "/" + stem + ".pb.go",
		"implant/vendor/github.com/bishopfox/sliver/protobuf/" + pkg + "/" + stem + ".pb.go",
	} {
		if _, err := os.Stat(filepath.Join(root, filepath.FromSlash(rel))); err != nil {
			t.Fatalf("%s missing after rename: %v", rel, err)
		}
	}
	body, err := os.ReadFile(filepath.Join(root, "protobuf", pkg, stem+".pb.go"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(body), "sliver.proto") || strings.Contains(string(body), "_sliver_proto") {
		t.Fatalf("stock proto name survived:\n%s", body)
	}
	if !strings.Contains(string(body), "_"+stem+"_proto_rawDesc") {
		t.Fatalf("identifier infix not morphed:\n%s", body)
	}
	// The descriptor hex must carry the new name, still the same byte length.
	if !strings.Contains(string(body), strings.Join(func() []string {
		out := make([]string, 0, len(stem)+6)
		for _, b := range []byte(stem + ".proto") {
			out = append(out, fmt.Sprintf("0x%02x", b))
		}
		return out
	}(), ", ")) {
		t.Fatalf("descriptor still has the stock proto name:\n%s", body)
	}

	rep2, err := Apply(Options{Root: root, Proto: true, ProtoPkg: true, Seed: seed})
	if err != nil {
		t.Fatal(err)
	}
	if rep2.Hits["file:sliver.proto"] != 0 || rep2.Hits["file:sliver.pb.go"] != 0 {
		t.Fatalf("rename is not idempotent: %+v", rep2.Hits)
	}
}

func TestGeneratorStubsGetProtoPkgRename(t *testing.T) {
	// Trim stubs are written after the proto-pkg walk, so their stock protobuf
	// import paths have to be morphed at write time; otherwise implants fail to
	// build with "cannot find module providing package .../protobuf/commonpb".
	root := writeTree(t, map[string]string{
		"go.mod": "module github.com/bishopfox/sliver\n\ngo 1.22\n",
		"implant/sliver/handlers/tunnel_handlers/portfwd_handler.go": "package tunnel_handlers\nimport (\n\t\"github.com/bishopfox/sliver/protobuf/commonpb\"\n\tpb \"github.com/bishopfox/sliver/protobuf/sliverpb\"\n)\nfunc StartPortForward(){}\n",
		"implant/sliver/handlers/tunnel_handlers/socks_handler.go":   "package tunnel_handlers\nimport \"github.com/bishopfox/sliver/protobuf/sliverpb\"\nfunc StartSocks(){}\n",
	})
	seed := []byte("seed")
	mappedSliver := string(morphIdent([]byte("sliverpb"), seed))
	mappedCommon := string(morphIdent([]byte("commonpb"), seed))
	if _, err := Apply(Options{Root: root, Generator: true, ProtoPkg: true, Seed: seed}); err != nil {
		t.Fatal(err)
	}
	pf, err := os.ReadFile(filepath.Join(root, "implant/sliver/handlers/tunnel_handlers/portfwd_handler.go"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(pf), "protobuf/commonpb") || strings.Contains(string(pf), "protobuf/sliverpb") {
		t.Fatalf("stub kept stock protobuf import path:\n%s", pf)
	}
	if !strings.Contains(string(pf), "protobuf/"+mappedCommon) {
		t.Fatalf("stub missing morphed commonpb (%s):\n%s", mappedCommon, pf)
	}
	socks, err := os.ReadFile(filepath.Join(root, "implant/sliver/handlers/tunnel_handlers/socks_handler.go"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(socks), "protobuf/"+mappedSliver) {
		t.Fatalf("socks stub missing morphed sliverpb (%s):\n%s", mappedSliver, socks)
	}

	rep, err := Apply(Options{Root: root, Generator: true, ProtoPkg: true, Seed: seed})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Hits["trim-tunnels-socks"] != 0 || rep.Hits["trim-tunnels-portfwd"] != 0 {
		t.Fatalf("morphed stubs must be idempotent, hits = %+v", rep.Hits)
	}
}

func TestRefuseSliverUI(t *testing.T) {
	root := writeTree(t, map[string]string{"go.mod": "module sliverui\n"})
	if _, err := Apply(Options{Root: root, Branding: true, NewModule: "github.com/labhost/implant"}); err == nil {
		t.Fatal("expected refuse")
	}
	if _, err := Apply(Options{Root: root, ProtoPkg: true, Seed: []byte("seed")}); err != nil {
		t.Fatalf("proto-pkg on sliver-ui must be allowed: %v", err)
	}
}

func TestApplyProtoPkgRenamesPackageAndDir(t *testing.T) {
	root := writeTree(t, map[string]string{
		"go.mod":                        "module github.com/bishopfox/sliver\n\ngo 1.22\n",
		"protobuf/sliverpb/sliver.go":   "package sliverpb\nvar file_sliverpb_sliver_proto_init = 1\nvar raw = []byte{0x73, 0x6c, 0x69, 0x76, 0x65, 0x72, 0x70,\n\t0x62, 0x1a}\nfunc GetJitter() {}\n",
		"protobuf/commonpb/commonpb.go": "package commonpb\nconst TypeName = \"github.com/bishopfox/sliver/protobuf/commonpb\"\n",
		"implant/a.go":                  "package implant\nimport \"github.com/bishopfox/sliver/protobuf/sliverpb\"\n",
		"implant/vendor/github.com/bishopfox/sliver/protobuf/sliverpb/sliver.go": "package sliverpb\n",
		"internal/loader/implant_clean.go":                                       "package loader\nconst needle = \"sliverpb\"\n",
	})
	seed := []byte("seed")
	mapped := string(morphIdent([]byte("sliverpb"), seed))
	if len(mapped) != 8 {
		t.Fatalf("mapped sliverpb len = %d (%q)", len(mapped), mapped)
	}
	rep, err := Apply(Options{Root: root, Proto: true, ProtoPkg: true, Seed: seed})
	if err != nil {
		t.Fatal(err)
	}
	if !rep.NeedsUIBuild {
		t.Fatal("proto-pkg requires UI rebuild")
	}
	if got := rep.Mapping["sliverpb"]; got != mapped {
		t.Fatalf("mapping sliverpb = %q want %q", got, mapped)
	}
	if got := rep.Mapping["dnspb"]; got == "" || len(got) != 5 {
		t.Fatalf("mapping dnspb = %q", got)
	}
	// commonpb carries the "github.com/bishopfox/sliver/protobuf/commonpb" type
	// path inside the binary; it must be morphed like sliverpb/dnspb.
	mappedCommon := rep.Mapping["commonpb"]
	if mappedCommon == "" || len(mappedCommon) != 8 {
		t.Fatalf("mapping commonpb = %q", mappedCommon)
	}
	if _, err := os.Stat(filepath.Join(root, "protobuf", "commonpb")); !os.IsNotExist(err) {
		t.Fatal("stock protobuf/commonpb dir must be gone")
	}
	if st, err := os.Stat(filepath.Join(root, "protobuf", mappedCommon)); err != nil || !st.IsDir() {
		t.Fatalf("mapped commonpb dir missing: %v", err)
	}
	commonSrc, err := os.ReadFile(filepath.Join(root, "protobuf", mappedCommon, "commonpb.go"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(commonSrc), "protobuf/commonpb") {
		t.Fatalf("commonpb type path not morphed:\n%s", commonSrc)
	}
	if _, err := os.Stat(filepath.Join(root, "protobuf", "sliverpb")); !os.IsNotExist(err) {
		t.Fatal("stock protobuf/sliverpb dir must be gone")
	}
	newDir := filepath.Join(root, "protobuf", mapped)
	if st, err := os.Stat(newDir); err != nil || !st.IsDir() {
		t.Fatalf("mapped dir missing: %s err=%v", newDir, err)
	}
	vendored := filepath.Join(root, "implant/vendor/github.com/bishopfox/sliver/protobuf", mapped)
	if st, err := os.Stat(vendored); err != nil || !st.IsDir() {
		t.Fatalf("vendored mapped dir missing: %s err=%v", vendored, err)
	}
	if _, err := os.Stat(filepath.Join(root, "implant/vendor/github.com/bishopfox/sliver/protobuf/sliverpb")); !os.IsNotExist(err) {
		t.Fatal("stock implant/vendor sliverpb dir must be gone")
	}
	raw, err := os.ReadFile(filepath.Join(newDir, "sliver.go"))
	if err != nil {
		t.Fatal(err)
	}
	s := string(raw)
	if strings.Contains(s, "sliverpb") {
		t.Fatalf("sliverpb still present: %s", s)
	}
	if !strings.Contains(s, "package "+mapped) {
		t.Fatalf("package clause: %s", s)
	}
	if !strings.Contains(s, "file_"+mapped+"_"+string(protoFileStemMorphed(seed))+"_proto_init") {
		t.Fatalf("generated infix not rewritten: %s", s)
	}
	wantHex := hexLit([]byte(mapped))
	if !strings.Contains(s, wantHex) {
		t.Fatalf("rawDesc hex not rewritten, want %s in %s", wantHex, s)
	}
	if strings.Contains(s, "GetJitter") {
		t.Fatalf("GetJitter still present: %s", s)
	}
	imp, _ := os.ReadFile(filepath.Join(root, "implant/a.go"))
	if !strings.Contains(string(imp), "github.com/bishopfox/sliver/protobuf/"+mapped) {
		t.Fatalf("import = %s", imp)
	}
	if strings.Contains(string(imp), "sliverpb") {
		t.Fatalf("importer still has sliverpb: %s", imp)
	}
	clean, _ := os.ReadFile(filepath.Join(root, "internal/loader/implant_clean.go"))
	if !strings.Contains(string(clean), "sliverpb") {
		t.Fatal("implant_clean must keep stock sliverpb")
	}

	if _, err := Apply(Options{Root: root, Proto: true, ProtoPkg: true, Seed: seed}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "protobuf", "sliverpb")); !os.IsNotExist(err) {
		t.Fatal("stock sliverpb dir reappeared")
	}
}

func TestApplyProtoPkgIdempotentNeedles(t *testing.T) {
	seed := []byte("seed")
	mapped := string(morphIdent([]byte("sliverpb"), seed))
	root := writeTree(t, map[string]string{
		"go.mod":                            "module github.com/bishopfox/sliver\n\ngo 1.22\n",
		"protobuf/" + mapped + "/sliver.go": "package " + mapped + "\n",
	})
	rep, err := Apply(Options{Root: root, ProtoPkg: true, Seed: seed})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Hits["sliverpb"] != 0 {
		t.Fatalf("hits sliverpb = %d, want 0", rep.Hits["sliverpb"])
	}
}

// Container builds rename the protobuf package dirs inside an overlay layer,
// where os.Rename can fail with EXDEV. renameDir/copyTree must still produce a
// complete tree.
func TestCopyTreeKeepsContentAndModes(t *testing.T) {
	src := t.TempDir()
	if err := os.MkdirAll(filepath.Join(src, "pkg", "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "pkg", "a.go"), []byte("package a\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "pkg", "sub", "b.go"), []byte("package sub\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(t.TempDir(), "copied")
	if err := copyTree(filepath.Join(src, "pkg"), dst); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(dst, "sub", "b.go"))
	if err != nil || string(raw) != "package sub\n" {
		t.Fatalf("nested copy = %q err=%v", raw, err)
	}
	st, err := os.Stat(filepath.Join(dst, "sub", "b.go"))
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %v, want 0600", st.Mode().Perm())
	}
}

func TestRenameDirMovesTree(t *testing.T) {
	root := t.TempDir()
	oldDir := filepath.Join(root, "sliverpb")
	if err := os.MkdirAll(oldDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(oldDir, "x.go"), []byte("package sliverpb\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	newDir := filepath.Join(root, "cpmfczjv")
	if err := renameDir(oldDir, newDir); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(oldDir); !os.IsNotExist(err) {
		t.Fatal("source dir still exists")
	}
	raw, err := os.ReadFile(filepath.Join(newDir, "x.go"))
	if err != nil || !strings.Contains(string(raw), "sliverpb") {
		t.Fatalf("moved file = %q err=%v", raw, err)
	}
}

// SkipTrim builds a full-feature teamserver: upstream implant sources must stay
// untouched (no stubs, no runner pivots rewrites).
func TestSkipTrimKeepsUpstreamSources(t *testing.T) {
	upstream := "package extension\n\nimport \"github.com/tetratelabs/wazero\"\n\nvar _ wazero.Runtime\n"
	runner := "PeerID: pivots.MyPeerID,\n"
	root := writeTree(t, map[string]string{
		"go.mod":                           "module github.com/bishopfox/sliver\n\ngo 1.22\n",
		"implant/sliver/extension/wasm.go": upstream,
		"implant/sliver/runner/runner.go":  runner,
	})

	rep, err := Apply(Options{Root: root, Generator: true, SkipTrim: true})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Hits["trim-skipped"] != 1 {
		t.Fatalf("trim-skipped = %d, hits=%+v", rep.Hits["trim-skipped"], rep.Hits)
	}
	for id, n := range rep.Hits {
		if strings.HasPrefix(id, "trim-") && id != "trim-skipped" {
			t.Fatalf("trim patch %q applied with SkipTrim (%d)", id, n)
		}
	}
	raw, _ := os.ReadFile(filepath.Join(root, "implant/sliver/extension/wasm.go"))
	if string(raw) != upstream {
		t.Fatalf("wasm.go was stubbed despite SkipTrim:\n%s", raw)
	}
	run, _ := os.ReadFile(filepath.Join(root, "implant/sliver/runner/runner.go"))
	if !strings.Contains(string(run), "pivots.MyPeerID") {
		t.Fatalf("runner.go was trimmed despite SkipTrim:\n%s", run)
	}
}

func TestRelativePathRejected(t *testing.T) {
	if _, err := Apply(Options{Root: "tmp/sliver", Branding: true}); err == nil {
		t.Fatal("expected abs path error")
	}
}

// The minimal profile must be opt-in: lite keeps process dump + the anti-debug
// probe, minimal replaces both files, and a down-switch is reported instead of
// silently keeping the removal.
func TestTrimMinimalProfile(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"", TrimLite}, {"1", TrimLite}, {"true", TrimLite}, {"lite", TrimLite},
		{"0", TrimFull}, {"false", TrimFull}, {"full", TrimFull},
		{"minimal", TrimMinimal}, {" MINIMAL ", TrimMinimal},
		{"packer", TrimLite},
	} {
		if got := NormalizeTrimLevel(tc.in); got != tc.want {
			t.Errorf("NormalizeTrimLevel(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	tree := func() string {
		return writeTree(t, map[string]string{
			"go.mod": "module github.com/bishopfox/sliver\n\ngo 1.22\n",
			"implant/sliver/procdump/dump_windows.go": "package procdump\n\n" +
				"import \"github.com/bishopfox/sliver/implant/sliver/syscalls\"\n\n" +
				"func dumpProcess(pid int32) (ProcessDump, error) {\n\t_ = syscalls.MiniDumpWriteDump\n\treturn nil, nil\n}\n",
			"implant/sliver/limits/limits_windows.go": "package limits\n\n" +
				"func PlatformLimits() {\n\tkernel32 := syscall.MustLoadDLL(\"kernel32.dll\")\n" +
				"\tisDebuggerPresent := kernel32.MustFindProc(\"IsDebuggerPresent\")\n}\n",
		})
	}

	// lite: neither stub is written.
	liteRoot := tree()
	liteRep, err := Apply(Options{Root: liteRoot, Generator: true, TrimLevel: TrimLite})
	if err != nil {
		t.Fatal(err)
	}
	if liteRep.Hits["minimal-no-procdump(needs-minimal)"] != 1 || liteRep.Hits["minimal-no-antidebug(needs-minimal)"] != 1 {
		t.Fatalf("lite hits = %+v", liteRep.Hits)
	}
	procdumpLite, _ := os.ReadFile(filepath.Join(liteRoot, "implant/sliver/procdump/dump_windows.go"))
	if !strings.Contains(string(procdumpLite), "MiniDumpWriteDump") {
		t.Fatal("lite must keep the process-dump implementation")
	}

	// minimal: both files replaced, no tell strings left.
	minRoot := tree()
	rep, err := Apply(Options{Root: minRoot, Generator: true, TrimLevel: TrimMinimal})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Hits["minimal-no-procdump"] != 1 || rep.Hits["minimal-no-antidebug"] != 1 {
		t.Fatalf("minimal hits = %+v", rep.Hits)
	}
	procdump, _ := os.ReadFile(filepath.Join(minRoot, "implant/sliver/procdump/dump_windows.go"))
	if strings.Contains(string(procdump), "MiniDumpWriteDump") || strings.Contains(string(procdump), "syscalls") {
		t.Fatalf("minimal dump stub still references the dump path:\n%s", procdump)
	}
	if !strings.Contains(string(procdump), "disabled in this implant build") {
		t.Fatalf("minimal dump stub must return a clear error:\n%s", procdump)
	}
	limits, _ := os.ReadFile(filepath.Join(minRoot, "implant/sliver/limits/limits_windows.go"))
	if strings.Contains(string(limits), "IsDebuggerPresent") {
		t.Fatalf("minimal limits stub still probes for a debugger:\n%s", limits)
	}
	if !strings.Contains(string(limits), "func isDomainJoined()") || !strings.Contains(string(limits), "func PlatformLimits()") {
		t.Fatalf("minimal limits stub must keep the package API:\n%s", limits)
	}

	// Down-switch on the minimal tree: reported, not silently ignored.
	down, err := Apply(Options{Root: minRoot, Generator: true, TrimLevel: TrimLite})
	if err != nil {
		t.Fatal(err)
	}
	if down.Hits["minimal-no-procdump(stale-minimal)"] != 1 {
		t.Fatalf("down-switch must be reported, hits = %+v", down.Hits)
	}
}

// Trim stubs are written into the checkout *after* the protobuf family rename,
// and they are copied verbatim into the generated implant tree. A stub that
// mentions a renamed identifier (e.g. the ProcessDump interface) still compiles
// in the checkout but fails at generate time with "undefined: <name>".
// minimal+ is strictly stronger than minimal: the minimal stubs still apply and
// the AMSI/ETW call sites are patched out.
func TestTrimMinimalPlusProfile(t *testing.T) {
	if got := NormalizeTrimLevel("minimal+"); got != TrimMinimalPlus {
		t.Fatalf("minimal+ normalized to %q", got)
	}
	for _, alias := range []string{"minimalplus", " MINIMAL-PLUS ", "minimal_plus"} {
		if got := NormalizeTrimLevel(alias); got != TrimMinimalPlus {
			t.Errorf("%q normalized to %q", alias, got)
		}
	}
	if trimRank(TrimLite) >= trimRank(TrimMinimal) ||
		trimRank(TrimMinimal) >= trimRank(TrimMinimalPlus) ||
		trimRank(TrimMinimalPlus) >= trimRank(TrimFull) {
		t.Fatal("trim levels must be strictly ordered")
	}

	tree := func() string {
		return writeTree(t, map[string]string{
			"go.mod": "module github.com/bishopfox/sliver\n\ngo 1.22\n",
			"implant/sliver/taskrunner/task_windows.go": "package taskrunner\n\n" +
				"import (\n\t\"github.com/bishopfox/sliver/implant/sliver/evasion\"\n)\n\n" +
				"func InProcExecuteAssembly(b []byte, a []string, r string, amsiBypass bool, etwBypass bool) (string, error) {\n" +
				"\tif amsiBypass {\n\t\terr := patchAmsi()\n\t\tif err != nil {\n\t\t\treturn \"\", err\n\t\t}\n\t}\n" +
				"\tif etwBypass {\n\t\terr := patchEtw()\n\t\tif err != nil {\n\t\t\treturn \"\", err\n\t\t}\n\t}\n" +
				"\treturn \"\", nil\n}\n\nfunc refresh() error {\n" +
				"\tif true {\n\t\terr := evasion.RefreshPE(ntdllPath)\n\t\tif err != nil {\n\t\t\treturn err\n\t\t}\n" +
				"\t\terr = evasion.RefreshPE(kernel32dllPath)\n\t\tif err != nil {\n\t\t\treturn err\n\t\t}\n\t}\n\treturn nil\n}\n",
			"implant/sliver/procdump/dump_windows.go": "package procdump\n\nfunc dumpProcess(pid int32) (interface{ Data() []byte }, error) { return nil, nil }\n",
		})
	}

	// lite: no minimal, no minimal+ patches.
	liteRoot := tree()
	liteRep, err := Apply(Options{Root: liteRoot, Generator: true, TrimLevel: TrimLite})
	if err != nil {
		t.Fatal(err)
	}
	if liteRep.Hits["minimalplus-no-amsi(needs-minimal+)"] != 0 && liteRep.Hits["minimalplus-no-amsi"] != 0 {
		t.Fatalf("lite must not apply minimal+ patches: %+v", liteRep.Hits)
	}
	body, _ := os.ReadFile(filepath.Join(liteRoot, "implant/sliver/taskrunner/task_windows.go"))
	if !strings.Contains(string(body), "err := patchAmsi()") {
		t.Fatal("lite must keep the AMSI patch call")
	}

	// minimal+: minimal stubs + both call sites replaced + import dropped.
	plusRoot := tree()
	plusRep, err := Apply(Options{Root: plusRoot, Generator: true, TrimLevel: TrimMinimalPlus})
	if err != nil {
		t.Fatal(err)
	}
	if plusRep.Hits["minimalplus-no-amsi"] != 1 || plusRep.Hits["minimalplus-no-etw"] != 1 ||
		plusRep.Hits["minimalplus-drop-evasion-import"] != 1 {
		t.Fatalf("minimal+ hits = %+v", plusRep.Hits)
	}
	if plusRep.Hits["minimal-no-procdump"] != 1 {
		t.Fatalf("minimal+ must include the minimal stubs: %+v", plusRep.Hits)
	}
	patched, _ := os.ReadFile(filepath.Join(plusRoot, "implant/sliver/taskrunner/task_windows.go"))
	src := string(patched)
	if strings.Contains(src, "patchAmsi()") || strings.Contains(src, "patchEtw()") {
		t.Fatal("minimal+ must not call the AMSI/ETW patch routines")
	}
	if strings.Contains(src, "evasion.") || strings.Contains(src, "implant/sliver/evasion") {
		t.Fatal("minimal+ must unlink the evasion package")
	}
}

func TestTrimStubsAvoidRenamedIdents(t *testing.T) {
	seed := []byte("0123456789abcdef")
	for _, stub := range generatorFileStubs {
		// The generator morphs protobuf *package* paths in stub bodies; it does
		// not morph the family identifiers, so any identifier left here is a
		// generate-time "undefined: <name>" waiting to happen.
		body := string(rewriteProtoPkgIdents(stub.Body, seed))
		for _, needle := range ProtoNeedles {
			if needle == "" || strings.HasPrefix(needle, "name=") {
				continue
			}
			if strings.Contains(body, needle) {
				t.Errorf("stub %s references %q, which the proto family rename rewrites", stub.ID, needle)
			}
		}
	}
}

func writeTree(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for name, body := range files {
		p := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}
