package contract
import(chain "chainmaker.org/chainmaker/contract-sdk-go/v2/sdk";"chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo")
func persist(key,value string)protogo.Response{if err:=chain.Instance.PutState("records",key,value);err!=nil{return chain.Error(err.Error())};return chain.Success([]byte(value))}
