package audit

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path"
	"sort"
	"strconv"
	"strings"

	"golang.org/x/mod/modfile"
	"golang.org/x/mod/module"
)

// PackageModuleContext describes the submitted main module's local build inputs.
// A published interface digest identifies source signatures, not a deployed VM.
type PackageModuleContext struct {
	Entry        string         `json:"entry_module"`
	EntryPath    string         `json:"entry_manifest"`
	EntrySHA     string         `json:"entry_manifest_sha256"`
	Owner        string         `json:"owner_module"`
	OwnerPath    string         `json:"owner_manifest"`
	OwnerSHA     string         `json:"owner_manifest_sha256"`
	ModuleSetSHA string         `json:"module_set_sha256"`
	SDKVersion   string         `json:"declared_sdk,omitempty"`
	SDKStatus    string         `json:"sdk_status"`
	Imports      []ModuleImport `json:"local_imports,omitempty"`
}

type ModuleImport struct {
	Path        string `json:"path"`
	Directory   string `json:"directory"`
	Owner       string `json:"owner_manifest"`
	Required    string `json:"required_version,omitempty"`
	Replacement string `json:"entry_replacement,omitempty"`
}

type submittedModule struct {
	dir         string
	file        File
	mod         *modfile.File
	version     string
	replacement string
}

type moduleLayout struct {
	entry       *submittedModule
	owners      map[string]*submittedModule
	packages    map[string][]File
	metadata    []File
	metadataSHA string
	sdk         SDKReference
	pinned      *PackageSDKInterface
}

func (s packageSyntax) sourceImportDirectory(module, name string) (string, bool) {
	if s.moduleImports != nil {
		dir, ok := s.moduleImports[name]
		return dir, ok
	}
	return localImportDirectory(module, name)
}

func ownerAt(dir string, modules map[string]*submittedModule) *submittedModule {
	for {
		if m := modules[dir]; m != nil {
			return m
		}
		if dir == "." {
			return nil
		}
		dir = path.Dir(dir)
	}
}

func hasNestedModuleManifest(s Snapshot) bool {
	for _,f:=range s.Manifest.Files {if strings.HasSuffix(f.Path,"/go.mod") {return true}}
	return false
}

func layoutFromSnapshot(s Snapshot) *moduleLayout {
	if hasGoWorkspace(s.Manifest.Files) {
		return nil
	}
	modules := map[string]*submittedModule{}
	names := map[string]*submittedModule{}
	layout := &moduleLayout{owners: map[string]*submittedModule{}, packages: map[string][]File{}}
	for _, f := range s.Manifest.Files {
		dir := path.Dir(f.Path)
		if IsModuleMetadata(f.Path) {
			layout.metadata = append(layout.metadata, f)
		}
		switch {
		case path.Base(f.Path) == "go.mod":
			m, err := modfile.Parse(f.Path, f.Data, nil)
			if err != nil || m.Module == nil || module.CheckImportPath(m.Module.Mod.Path) != nil || names[m.Module.Mod.Path] != nil {
				return nil
			}
			v := &submittedModule{dir: dir, file: f, mod: m}
			modules[dir] = v
			names[m.Module.Mod.Path] = v
		case strings.HasSuffix(f.Path, ".go"):
			layout.packages[dir] = append(layout.packages[dir], f)
		}
	}
	if len(modules) < 2 {
		return nil
	}
	for dir, files := range layout.packages {
		owner := ownerAt(dir, modules)
		if owner == nil {
			return nil
		}
		layout.owners[dir] = owner
		for _, f := range files {
			set := token.NewFileSet()
			unit, err := parser.ParseFile(set, f.Path, f.Data, parser.ParseComments|parser.DeclarationErrors)
			if err != nil {
				return nil
			}
			if unit.Name.Name == "main" {
				for _, decl := range unit.Decls {
					fn, ok := decl.(*ast.FuncDecl)
					if !ok || fn.Recv != nil || fn.Name.Name != "main" {
						continue
					}
					if fn.Body == nil || fn.Type.Params.NumFields() != 0 || fn.Type.Results.NumFields() != 0 ||
						fn.Type.TypeParams.NumFields() != 0 || !unconditionalGoFile(f, set.Position(unit.Package).Offset) || (layout.entry != nil && owner != layout.entry) {
						return nil
					}
					layout.entry = owner
				}
			}
		}
	}
	entry := layout.entry
	if entry == nil || len(entry.mod.Exclude) > 0 {
		return nil
	}
	require := map[string]string{}
	for _, r := range entry.mod.Require {
		if require[r.Mod.Path] != "" {
			return nil
		}
		require[r.Mod.Path] = r.Mod.Version
	}
	// Resolve replacements as the main module sees them, using only snapshot
	// paths. A sibling directory alone is not evidence of a dependency.
	for _, r := range entry.mod.Replace {
		if r.Old.Version != "" {
			return nil
		}
		local := r.New.Path
		if require[r.Old.Path] == "" || r.New.Version != "" || !(local == "." || local == ".." || strings.HasPrefix(local, "./") || strings.HasPrefix(local, "../")) ||
			strings.ContainsAny(local, "\\:") {
			return nil
		}
		dir := path.Join(entry.dir, local)
		if dir == ".." || strings.HasPrefix(dir, "../") {
			return nil
		}
		target := modules[dir]
		if target == nil || target == entry || target.mod.Module.Mod.Path != r.Old.Path || target.replacement != "" {
			return nil
		}
		target.version, target.replacement = require[r.Old.Path], local
	}
	// The parent report knows about all packages. Do not attach an
	// unselected sibling or a dependency with a conflicting version to it.
	for _, m := range modules {
		if m == entry {
			continue
		}
		if m.replacement == "" {
			return nil
		}
		for _, r := range m.mod.Require {
			if v, ok := require[r.Mod.Path]; !ok || v != r.Mod.Version {
				return nil
			}
		}
	}
	importPaths := map[string]bool{}
	for dir, m := range layout.owners {
		name := m.packagePath(dir)
		if importPaths[name] {
			return nil
		}
		for dep := range require {
			if len(dep) > len(m.mod.Module.Mod.Path) && (dep == name || strings.HasPrefix(name, dep+"/")) {
				return nil
			}
		}
		importPaths[name] = true
	}
	layout.metadataSHA = Hash(JSON(layout.metadata))
	layout.sdk, layout.pinned = declaredModuleInterface(*entry, layout.metadata, require[storeRoleSDK])
	return layout
}

func (m submittedModule) packagePath(dir string) string {
	if dir == m.dir {
		return m.mod.Module.Mod.Path
	}
	return path.Join(m.mod.Module.Mod.Path, strings.TrimPrefix(dir, m.dir+"/"))
}

const earlySDKVersion = "v2.3.3-0.20230112114602-93f6adab4548"
const earlySDKSum = "h1:SzmOPe4Rw/YbsCIi2JkR+cdCM/ySb6B5UDMgrEo0GGk="
const earlySDKModSum = "h1:27Kc3H4OKiVP73PgJNBwwYoKaEM3XJ8livlS4H8Btsk="

func declaredModuleInterface(entry submittedModule, files []File, version string) (SDKReference, *PackageSDKInterface) {
	ref := SDKReference{DeclaredVersion: version, Status: "MODULE_SDK_INTERFACE_UNVERIFIED"}
	if version == "" {
		return ref, nil
	}
	for _, r := range entry.mod.Replace {
		if r.Old.Path == storeRoleSDK {
			return ref, nil
		}
	}
	for _, f := range files {
		if f.Path != path.Join(entry.dir, "go.sum") {
			continue
		}
		// Reuse the existing release catalog against the grammar-validated
		// requirement and the original, unmodified checksum bytes.
		decl := File{Path: "go.mod", Data: []byte("module review.local/input\nrequire " + storeRoleSDK + " " + version + "\n")}
		sum := f
		sum.Path = "go.sum"
		input := Snapshot{Manifest: Manifest{Files: []File{decl, sum}}}
		var pin *PackageSDKInterface
		if version == earlySDKVersion {
			if !storeRolePinnedModule(input, storeRoleSDK, version, earlySDKSum) {
				return ref, nil
			}
			var count int
			for _, line := range strings.Split(string(f.Data), "\n") {
				a := strings.Fields(line)
				if len(a) == 3 && a[0] == storeRoleSDK && a[1] == version+"/go.mod" {
					if a[2] != earlySDKModSum {
						return ref, nil
					}
					count++
				}
			}
			schema := embeddedSDKSchema232()
			if count != 1 || !schema.valid || schema.digest != "8c379fdea162bcc97ca9e9a3d17679b1e2d3647a24306c5bb776a2e78bbe4f96" {
				return ref, nil
			}
			methods := map[string]string{}
			for k, v := range schema.methods {
				methods[k] = v
			}
			pin = &PackageSDKInterface{Module: storeRoleSDK, Version: version, ModuleSum: earlySDKSum, GoModSum: earlySDKModSum, InterfaceSHA: schema.digest, Methods: methods, Scope: "Signatures in the declared, checksum-matched release."}
		} else {
			pin = pinnedPackageSDKInterface(input, version)
		}
		if pin == nil {
			return ref, nil
		}
		ref.Status = "MODULE_DECLARED_SDK_INTERFACE_PINNED"
		ref.InterfaceSHA, ref.Methods = pin.InterfaceSHA, pin.Methods
		return ref, pin
	}
	return ref, nil
}

func (l *moduleLayout) views(s Snapshot) []auditPackage {
	syntax := map[string]packageSyntax{}
	index := map[string]string{}
	for dir, files := range l.packages {
		m := l.owners[dir]
		index[m.packagePath(dir)] = dir
		syntax[dir] = parsePackageSyntax(files)
	}
	for dir, parsed := range syntax {
		parsed.moduleImports = index
		syntax[dir] = parsed
	}
	var out []auditPackage
	for dir, files := range l.packages {
		m, e := l.owners[dir], l.entry
		ctx := &PackageModuleContext{Entry: e.mod.Module.Mod.Path, EntryPath: e.file.Path, EntrySHA: e.file.SHA256,
			Owner: m.mod.Module.Mod.Path, OwnerPath: m.file.Path, OwnerSHA: m.file.SHA256, ModuleSetSHA: l.metadataSHA,
			SDKVersion: l.sdk.DeclaredVersion, SDKStatus: l.sdk.Status}
		imports := map[string]bool{}
		var missing []string
		for _, unit := range syntax[dir].files {
			for _, spec := range unit.tree.Imports {
				name, err := strconv.Unquote(spec.Path.Value)
				if err != nil || imports[name] {
					continue
				}
				imports[name] = true
				if target, ok := index[name]; ok {
					owner := l.owners[target]
					ctx.Imports = append(ctx.Imports, ModuleImport{name, target, owner.file.Path, owner.version, owner.replacement})
				} else {
					for _, owner := range l.owners {
						if name == owner.mod.Module.Mod.Path || strings.HasPrefix(name, owner.mod.Module.Mod.Path+"/") {
							missing = append(missing, name)
							break
						}
					}
				}
			}
		}
		sort.Slice(ctx.Imports, func(i, j int) bool { return ctx.Imports[i].Path < ctx.Imports[j].Path })
		view := Snapshot{Manifest: Manifest{Version: s.Manifest.Version}, moduleContext: ctx, moduleSDK: &l.sdk, localSDKInterface: l.pinned}
		view.Manifest.Files = append(view.Manifest.Files, l.metadata...)
		view.Manifest.Files = append(view.Manifest.Files, files...)
		if dir == "." {
			view.Policy = s.Policy
			for _, f := range s.Manifest.Files {
				if f.Path == "audit-policy.json" {
					view.Manifest.Files = append(view.Manifest.Files, f)
				}
			}
		}
		sort.Slice(view.Manifest.Files, func(i, j int) bool { return view.Manifest.Files[i].Path < view.Manifest.Files[j].Path })
		view.Digest = Hash(JSON(view.Manifest))
		p := auditPackage{directory: dir, view: view}
		for _, edge := range ctx.Imports {
			p.imports = append(p.imports, edge.Directory)
		}
		sort.Strings(p.imports)
		p.bindings, p.unresolved = localConstantBindings("", syntax[dir], syntax)
		p.unresolved = append(p.unresolved, missing...)
		sort.Strings(p.unresolved)
		p.view.localConstantUses = p.bindings
		p.view.localCallUses, p.view.localAdapterUses = localCallBindings("", syntax[dir], syntax, l.pinned)
		p.bootstrap = localPackageBootstrap("", syntax[dir], syntax, l.pinned, p.view.localCallUses)
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].directory < out[j].directory })
	attachDefaultReaders("", syntax, out)
	return out
}
