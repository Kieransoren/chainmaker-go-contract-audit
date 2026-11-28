package contract
import(cm "chainmaker.org/chainmaker/contract-sdk-go/v2/sdk";"chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo")
func commit(entry string)protogo.Response{value:="/"+entry;if failure:=writeEntry(value);failure!=nil{return cm.Error(failure.Error())};return cm.Success([]byte(value))}
