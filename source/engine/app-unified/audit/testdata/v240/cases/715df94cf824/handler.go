package contract
import(cm "chainmaker.org/chainmaker/contract-sdk-go/v2/sdk";"chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo")
import("strconv")
func acceptNote(body string)protogo.Response{number,problem:=strconv.ParseInt(body,10,64);if problem!=nil{return cm.Error(problem.Error())};if number>90000||number<400{return cm.Error("amount range")};tokens:=int16(number);value:=strconv.FormatInt(int64(tokens),10);if problem:=persistNote(value);problem!=nil{return cm.Error(problem.Error())};return cm.Success([]byte(value))}
