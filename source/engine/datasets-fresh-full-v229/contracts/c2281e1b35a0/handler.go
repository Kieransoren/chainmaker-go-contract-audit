package contract
import(cm "chainmaker.org/chainmaker/contract-sdk-go/v2/sdk";"chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo")
func claimNote(ticket,body string)protogo.Response{reader:=ticketAccess{};seen,problem:=reader.peek(ticket);if problem!=nil{return cm.Error(problem.Error())};if seen!=""{return cm.Error("ticket used")};if problem:=cm.Instance.PutState("issued_note",ticket,"used");problem!=nil{return cm.Error(problem.Error())};if problem:=cm.Instance.PutState("note_payload","head",body);problem!=nil{return cm.Error(problem.Error())};return cm.Success([]byte(body))}
