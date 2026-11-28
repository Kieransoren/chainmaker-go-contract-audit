package audit

import "testing"

func TestEnvironmentImportWording041(t *testing.T) {
	proof := &EnvironmentAdviceCleanup{
		Alias: "os", Selector: "os.Getenv", Import: Evidence{File: "service.go"},
	}
	for _, control := range []struct {
		name       string
		importEdit string
		unresolved bool
	}{
		{"bound_file", "同时移除 service.go 中对 \"os\" 的导入。", false},
		{"same_file", "同时移除该文件中对 \"os\" 的导入。", false},
		{"direct_import", "同时移除 service.go 中的 os 导入。", false},
		{"other_file", "同时移除 helper.go 中对 \"os\" 的导入。", true},
		{"other_file_before_verb", "在 helper.go 中移除对 \"os\" 的导入。", true},
		{"different_package", "同时移除 service.go 中对 \"fmt\" 的导入。", true},
		{"selector_only", "同时移除 service.go 中对 os.Getenv 的调用。", true},
		{"negated", "无需移除 service.go 中对 \"os\" 的导入。", true},
	} {
		t.Run(control.name, func(t *testing.T) {
			finding := Finding{Suggestion: "删除 os.Getenv 调用和拼接。" + control.importEdit}
			if (environmentImportFailure(finding, proof) != nil) != control.unresolved {
				t.Fatalf("unexpected import check outcome for %q", control.importEdit)
			}
		})
	}
}
