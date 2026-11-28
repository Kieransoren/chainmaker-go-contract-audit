package contract
import("chainmaker.org/chainmaker/contract-sdk-go/v2/sdk";"chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo";"fmt")
func writeValue(value string)error{return sdk.Instance.PutState("vault","value",value)}
func verifyActor()error{org,err:=sdk.Instance.GetSenderOrgId();if err!=nil{return err};pk,err:=sdk.Instance.GetSenderPk();if err!=nil{return err};if org!="acceptance.owner.chain"||pk!="8888888888888888888888888888888888888888888888888888888888888888"{return fmt.Errorf("forbidden")};return nil}
func persist(raw string)protogo.Response{if err:=verifyActor();err!=nil{return sdk.Error(err.Error())};if err:=writeValue(raw);err!=nil{return sdk.Error(err.Error())};return sdk.Success([]byte(raw))}
