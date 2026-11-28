package contract
import("chainmaker.org/chainmaker/contract-sdk-go/v2/sdk";"chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo";"fmt")
func checkReviewer()error{role,e:=sdk.Instance.GetSenderRole();if e!=nil{return e};if role!="reviewer"{return fmt.Errorf("reviewer required")};return nil}
func approve(raw string)protogo.Response{result:=persist(raw);if e:=checkReviewer();e!=nil{return sdk.Error(e.Error())};return result}
