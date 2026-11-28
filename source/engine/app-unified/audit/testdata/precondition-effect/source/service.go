// Contract declaration: record stores its body byte-for-byte, including empty input, unless an amount policy explicitly permits decimal normalization. Diagnostic observations are permitted; they must not replace business input.
package contract
import("chainmaker.org/chainmaker/contract-sdk-go/v2/pb/protogo")
func execute(args map[string][]byte)protogo.Response{return persist(string(args["key"]),decorate(string(args["body"]))) }
