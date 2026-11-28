package contract
import(cm "chainmaker.org/chainmaker/contract-sdk-go/v2/sdk";"chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo")
import("time";"strconv")
func acceptNote(body string)protogo.Response{value:=strconv.FormatInt(time.Now().UnixNano(),10)+"#"+body;if problem:=persistNote(value);problem!=nil{return cm.Error(problem.Error())};return cm.Success([]byte(value))}
