package audit

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
)

const responseAwareConditionalRepair = "conditional-call-writeback/3"

// responseFailureGuard binds an early return to the exact SDK call and its
// returned value. Unsupported forms leave the guard unverified.
func responseFailureGuard(s Snapshot, external Evidence) *Evidence {
	for _, file := range s.Manifest.Files {
		if file.Path != external.File {
			continue
		}
		set := token.NewFileSet()
		tree, err := parser.ParseFile(set, file.Path, file.Data, parser.DeclarationErrors)
		if err != nil {
			return nil
		}
		source := parsed{f: file, tree: tree, set: set, imports: factImports(tree)}
		for _, decl := range tree.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			for i := 1; i < len(fn.Body.List); i++ {
				assign, ok := fn.Body.List[i-1].(*ast.AssignStmt)
				if !ok || len(assign.Lhs) != 1 || len(assign.Rhs) != 1 {
					continue
				}
				call, ok := assign.Rhs[0].(*ast.CallExpr)
				if !ok || sdkCallName(call, source.imports) != "CallContract" || detectionEvidence(source, call) != external {
					continue
				}
				response, _ := assign.Lhs[0].(*ast.Ident)
				guard, ok := fn.Body.List[i].(*ast.IfStmt)
				if !ok || response == nil || response.Obj == nil || !detectionRejectResponse(guard, response, source) {
					return nil
				}
				evidence := detectionEvidence(source, guard)
				return &evidence
			}
		}
		return nil
	}
	return nil
}

func responseAwareWritebackAdvice(binding SourceRepair) string {
	status := fmt.Sprintf("核对第 %d 行跨合约调用的响应状态。若业务要求调用成功，应在失败时沿错误分支结束，跳过后续写入。", binding.Evidence[1].StartLine)
	if proof := binding.ResponseFailureGuard; proof != nil {
		status = fmt.Sprintf("保留第 %d 行绑定到该调用的响应状态检查和失败返回。", proof.StartLine)
	}
	return status + "核对被调方是否只做查询，并确认 VM 中嵌套调用的状态可见性。若调用的参数和业务顺序允许，先完成查询，再读取写回所依赖的状态。若业务要求保留读取顺序，应先确认运行时支持同一事务边界内的版本校验和写入，再处理旧值写回。" +
		repairBusinessConditions(binding.Kind, binding.PolicyGuard)
}
