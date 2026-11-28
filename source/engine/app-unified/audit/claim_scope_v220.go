package audit

import "regexp"

const ClaimScopePolicy220 = "source-claim-scope/1.0"

// Only an immediately following source-position criticism of this bounded
// quoted role is excluded. A denied criticism or later assertion is still checked.
var historyCriticismSuffix220 = regexp.MustCompile(`^[，,]?[ \t]*(?:(并非|并不是|不是|不能认定|不能说|不应认为)[ \t]*)?与(?:该)?源码(?:实际)?(?:(?:表达式|拼接|连接|成分|组件)(?:的)?)?(?:顺序|位置)(?:不符|不一致)`)
