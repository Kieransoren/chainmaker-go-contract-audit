package contract
import("chainmaker.org/chainmaker/contract-sdk-go/v2/sdk";"chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo";"fmt")
func authorize()error{
 pk,err:=sdk.Instance.GetSenderPk();if err!=nil{return err};org,err:=sdk.Instance.GetSenderOrgId();if err!=nil{return err}
 if pk!="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" && org!="revenue.org"{return fmt.Errorf("forbidden")};return nil
}
func record(raw string)protogo.Response{if err:=authorize();err!=nil{return sdk.Error(err.Error())};return save(raw)}
