package contract
import(cm "chainmaker.org/chainmaker/contract-sdk-go/v2/sdk";"chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo")
func(c *Contract)commit(entry string)protogo.Response{if failure:=c.writeEntry(entry);failure!=nil{return cm.Error(failure.Error())};stored,problem:=cm.Instance.GetState("invoice","entry");if problem!=nil{return cm.Error(problem.Error())};return cm.Success([]byte(stored))}
