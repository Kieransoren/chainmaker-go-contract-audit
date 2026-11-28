// Contract declaration: record must pass the current body byte-for-byte to PutState and return it on the normal SDK success path, including empty input. Diagnostic observations are permitted but must not replace business input. SDK success alone is not confirmation of ledger commit.
package contract
import "chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo"
func execute(args map[string][]byte) protogo.Response {
 key, body := string(args["key"]), string(args["body"])
 value := render(body)
 return persist(key,value)
}
