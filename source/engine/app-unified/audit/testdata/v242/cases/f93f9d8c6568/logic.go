package contract
import("strconv";"chainmaker.org/chainmaker/contract-sdk-go/v2/sdk";"chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo";"math")
func Move()protogo.Response{
args:=sdk.Instance.GetArgs();senderKey:=string(args["sender"]);receiverKey:=string(args["receiver"])
amount,err:=strconv.Atoi(string(args["amount"]));if err!=nil{return sdk.Error(err.Error())}
if amount<0{return sdk.Error("negative amount")};if senderKey==receiverKey{return sdk.Error("same account")};
senderText,err:=sdk.Instance.GetStateFromKey(senderKey);if err!=nil{return sdk.Error(err.Error())}
senderBalance,err:=strconv.Atoi(senderText);if err!=nil{return sdk.Error(err.Error())}
receiverText,err:=sdk.Instance.GetStateFromKey(receiverKey);if err!=nil{return sdk.Error(err.Error())}
receiverBalance,err:=strconv.Atoi(receiverText);if err!=nil{return sdk.Error(err.Error())}
if senderBalance<0||receiverBalance<0{return sdk.Error("negative balance")};if receiverBalance>math.MaxInt-amount{return sdk.Error("receiver overflow")};
if senderBalance<amount{return sdk.Error("insufficient")}
amount++;
senderBalance-=amount;receiverBalance+=amount
err=sdk.Instance.PutStateFromKey(senderKey,strconv.Itoa(senderBalance));if err!=nil{return sdk.Error(err.Error())};err=sdk.Instance.PutStateFromKey(receiverKey,strconv.Itoa(receiverBalance));if err!=nil{return sdk.Error(err.Error())};
return sdk.Success([]byte("ok"))}
