package contract
import(cm "chainmaker.org/chainmaker/contract-sdk-go/v2/sdk";"chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo")
func submitApproval(body string)protogo.Response{if problem:=requireRealm();problem!=nil{return cm.Error(problem.Error())};value:=body;if problem:=persistNote(value);problem!=nil{return cm.Error(problem.Error())};return cm.Success([]byte(value))}
