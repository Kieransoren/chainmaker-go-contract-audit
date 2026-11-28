// Declared business behavior: Each ticket, including empty ticket, may succeed at most once. Accept empty and nonempty body on first use. On success mark use and store note_payload/head, returning this body unchanged. Propagate every SDK read/write error. No failed-call atomicity, rollback or concurrency guarantee is declared.
package contract
import(cm "chainmaker.org/chainmaker/contract-sdk-go/v2/sdk";"chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo")
type Contract struct{}
func(c *Contract)InvokeContract(method string)protogo.Response{if method!="claim"{return cm.Error("unknown method")};return claimNote(string(cm.Instance.GetArgs()["ticket"]),string(cm.Instance.GetArgs()["body"]))}
