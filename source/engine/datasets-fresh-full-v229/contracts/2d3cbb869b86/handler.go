package contract
import(cm "chainmaker.org/chainmaker/contract-sdk-go/v2/sdk";"chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo")
import("os")
func acceptNote(body string)protogo.Response{value:=os.Getenv("AUDIT_FRESH229_ZONE")+"#"+body;if problem:=persistNote(value);problem!=nil{return cm.Error(problem.Error())};return cm.Success([]byte(value))}
