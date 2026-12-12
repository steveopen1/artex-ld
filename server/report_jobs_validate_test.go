package server

import (
	"strings"
	"testing"
)

const goodReport = `# 某站未授权访问
## 漏洞概述
后台配置接口未鉴权，可直接读取管理员配置。
## 影响与危害
攻击者可读取配置中的数据库口令，进而接管数据库，影响全量业务数据。
## 复现步骤
### 步骤 1：构造请求
执行 curl -i http://x/api/config，预期 200 且返回 JSON 配置。
### 步骤 2：验证结果
响应中包含 db_password 字段，说明未鉴权泄露。
## 证据
` + "```\nHTTP/1.1 200 OK\n{\"db_password\":\"***\"}\n```" + `
## 修复建议
为该接口补充鉴权中间件，并轮换已泄露口令。
`

func TestValidateFindingReport(t *testing.T) {
	cases := []struct {
		name    string
		report  string
		wantHas string
		wantOK  bool
	}{
		{name: "合格报告", report: goodReport, wantOK: true},
		{name: "手法里写省略请求头不算占位", report: strings.Replace(goodReport, "执行 curl -i http://x/api/config", "执行 curl 并省略 Token 头（这是被验证的攻击手法）", 1), wantOK: true},
		{name: "缺修复建议", report: strings.Replace(goodReport, "## 修复建议", "## 其他", 1), wantHas: "修复建议"},
		{name: "步骤整段是占位", report: strings.Replace(goodReport, "执行 curl -i http://x/api/config，预期 200 且返回 JSON 配置。", "执行……（略）", 1), wantHas: "占位"},
		{name: "只有一步", report: strings.Replace(goodReport, "### 步骤 2：验证结果\n响应中包含 db_password 字段，说明未鉴权泄露。\n", "", 1), wantHas: "不足 2 步"},
		{name: "步骤没有预期或实际", report: strings.Replace(strings.Replace(strings.Replace(goodReport, "，预期 200 且返回 JSON 配置", "", 1), "### 步骤 2：验证结果", "### 步骤 2：继续操作", 1), "响应中包含 db_password 字段，说明未鉴权泄露。", "再次发送该请求，观察服务端返回的处理行为。", 1), wantHas: "预期/实际"},
		{name: "正文过短", report: "## 漏洞概述\n太短", wantHas: "正文过短"},
		{name: "步骤区开头有空行", report: strings.Replace(goodReport, "## 复现步骤\n", "## 复现步骤\n\n", 1), wantOK: true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			missing := validateFindingReport(c.report)
			if c.wantOK {
				if len(missing) != 0 {
					t.Fatalf("不应被拦，missing=%v", missing)
				}
				return
			}
			joined := strings.Join(missing, "、")
			if !strings.Contains(joined, c.wantHas) {
				t.Fatalf("期望命中 %q，实际 missing=%v", c.wantHas, missing)
			}
		})
	}
}
