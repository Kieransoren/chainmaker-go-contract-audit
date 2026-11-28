package contract
import(cm "chainmaker.org/chainmaker/contract-sdk-go/v2/sdk";"chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo")
var lastNote string
func acceptNote(body string)protogo.Response{prior:=lastNote;lastNote=body;value:=prior+"#"+body;if problem:=persistNote(value);problem!=nil{return cm.Error(problem.Error())};return cm.Success([]byte(value))}
