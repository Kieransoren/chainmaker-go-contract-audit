package contract
import("chainmaker.org/chainmaker/contract-sdk-go/v2/sdk";"chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo";"strconv")
func deposit(raw string)protogo.Response{n,e:=strconv.ParseInt(raw,10,64);if e!=nil{return sdk.Error(e.Error())};amount:=int16(n);if amount<1 || amount>5000{return sdk.Error("amount range")};return persist(strconv.FormatInt(int64(amount),10))}
