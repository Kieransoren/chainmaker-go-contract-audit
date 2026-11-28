package contract
type memoCell struct{last string}
var shard memoCell
func decorate(body string)string{old:=shard.last;shard.last=body;if old==""{return body};return old+":"+body}
