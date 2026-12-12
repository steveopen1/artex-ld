package server

import (
	"strings"
	"testing"
)

// TestValidateFindingReport 覆盖报告发布闸门的四类判定：
// 合格 / 缺章节 / 复现步骤占位 / 正文过短。闸门判定错误会直接决定
// "报告进正式正文" 还是 "只留待补证草稿"，所以必须逐条锁住。
func TestValidateFindingReport(t *testing.T) {
	good := `# 某站未授权访问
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

	cases := []struct {
		name    string
		report  string
		wantHas string
		wantOK  bool
	}{
		{name: "合格报告", report: good, wantOK: true},
		{name: "缺修复建议", report: strings.Replace(good, "## 修复建议", "## 其他", 1), wantHas: "修复建议"},
		{name: "复现步骤含省略号占位", report: strings.Replace(good, "执行 curl -i http://x/api/config", "执行……（略）", 1), wantHas: "占位"},
		{name: "手法里写省略请求头不算占位", report: strings.Replace(good, "执行 curl -i http://x/api/config", "执行 curl 并省略 Token 头（这是被验证的攻击手法）", 1), wantHas: ""},
		{name: "正文过短", report: "## 漏洞概述\n太短", wantHas: "正文过短"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			missing := validateFindingReport(c.report)
			if c.wantOK {
				if len(missing) != 0 {
					t.Fatalf("合格报告不应被拦，missing=%v", missing)
				}
				return
			}
			joined := strings.Join(missing, "、")
			if !strings.Contains(joined, c.wantHas) {
				t.Fatalf("missing=%v，期望包含 %q", missing, c.wantHas)
			}
		})
	}
}
