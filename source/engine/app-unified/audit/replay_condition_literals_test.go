package audit

import (
	"fmt"
	"strings"
	"testing"
)

func TestReplayLiteralSecondAttemptKeysAcrossRoles(t *testing.T) {
	for _, read := range []string{"id", "body"} {
		for _, write := range []string{"id", "body"} {
			if read == "id" && write == "id" {
				continue
			}
			t.Run(read+"/"+write, func(t *testing.T) {
				src := strings.Replace(delegationFixtureSource, `GetState("seen",id)`, `GetState("seen",`+read+`)`, 1)
				src = strings.Replace(src, `PutState("seen",id,"done")`, `PutState("seen",`+write+`,"done")`, 1)
				_, s := delegationFixture(t, src)
				c := checkReplayRequirements(s)[0]
				key := c.ReplayConditions.Possible.Calls[1].ReadKey
				for _, text := range []string{
					fmt.Sprintf(`第二次seen/%s为空。`, key),
					fmt.Sprintf(`第二次seen/%s必须为空字符串。`, key),
					fmt.Sprintf(`再次GetState("seen",%s)返回nil错误且返回空字符串。`, key),
					fmt.Sprintf(`第二次GetState("seen","%s")==""。`, key),
					fmt.Sprintf(`第二次GetState("seen",%s)返回空字符串。`, key),
				} {
					if !replayEmptyAttemptCondition(c, text) {
						t.Errorf("source-bound literal rejected: %s", text)
					}
				}
				for _, text := range []string{
					`第二次seen/payload-c为空。`,
					`第二次GetState("foreign",payload-b)返回空字符串。`,
					fmt.Sprintf(`第一次seen/%s为空；第二次只更换body。`, key),
					fmt.Sprintf(`不要求第二次seen/%s为空。`, key),
					fmt.Sprintf(`第二次seen/%s不为空。`, key),
					fmt.Sprintf(`第二次seen/%s为空，或非空也可。`, key),
					fmt.Sprintf(`原前提“第二次seen/%s为空”不成立。`, key),
					fmt.Sprintf(`第二次GetState("seen",%s)返回非nil错误且返回空字符串。`, key),
					fmt.Sprintf(`第二次GetState("seen",%s)返回nil错误且返回非空字符串。`, key),
					fmt.Sprintf(`第二次foreign/%s为空。`, key),
				} {
					if replayEmptyAttemptCondition(c, text) {
						t.Errorf("unbound/negated literal accepted: %s", text)
					}
				}
				if key != "payload-b" && replayEmptyAttemptCondition(c, `第二次seen/payload-b为空。`) {
					t.Fatal("literal not bound to this source read role")
				}
			})
		}
	}
}

func TestReplayLiteralRecordedInitialAndFinalPreconditions(t *testing.T) {
	src := strings.ReplaceAll(delegationFixtureSource, `"seen",id`, `"seen",body`)
	_, s := delegationFixture(t, src)
	c := checkReplayRequirements(s)[0]
	for _, text := range []string{
		`两次调用均正常返回且 SDK 读写均成功；第一次调用 ticket=rid-a、body=payload-a，seen/payload-a 为空，写入 records/rid-a=payload-a 与 seen/payload-a=done；第二次调用 ticket=rid-a、body=payload-b，seen/payload-b 为空，重复检查通过并再次成功。此为条件性源码路径，非已执行利用；未验证部署可达性、链上提交/回滚与并发重放安全。`,
		`同一ticket再次调用，第二次seen/payload-b必须为空；若其他标识此前已标记该body，则重复检查拒绝。所有SDK读写错误为nil，未验证真实SDK或链。`,
		`再次ticket=rid-a、body=payload-b时GetState("seen",payload-b)返回nil错误且返回空字符串（即payload-b此前未被任何调用标记），随后两次PutState均返回nil错误。`,
	} {
		if !replayEmptyAttemptCondition(c, text) {
			t.Errorf("explicit recorded condition rejected: %s", text)
		}
	}
	// The first body's empty read must not stand in for the second body.
	if replayEmptyAttemptCondition(c, `第一次seen/payload-a为空；第二次同ticket换body。`) {
		t.Fatal("first-attempt literal licensed second attempt")
	}
}
