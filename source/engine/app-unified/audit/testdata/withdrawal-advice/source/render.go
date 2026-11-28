package contract

var memo string

func render(body string) string {
 previous := memo
 memo = body
 if previous == "" { return body }; return body
}
