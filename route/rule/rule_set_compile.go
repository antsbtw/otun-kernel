package rule

import (
	"bytes"
	"context"

	"github.com/sagernet/sing-box/common/srs"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/json"
)

// CompileRuleSet 把 JSON 源规则集编译成 srs 内容。
//
// 编译结果会再读回来、按加载时的同一套代码构建一遍：本地规则集加载失败会让内核拒绝启动，
// 所以凡是内核加载不了的（空规则、只有空数组的规则、非法正则 / 网段等）都在这里报错。
//
// 内容来自用户导入的列表，依赖库遇到个别怪值会 panic（如空的 domain_suffix），这里统一转成错误，
// 否则调用方 App 会闪退。
func CompileRuleSet(content []byte) (result []byte, err error) {
	defer func() {
		if recovered := recover(); recovered != nil {
			result, err = nil, E.New("invalid rule-set: ", recovered)
		}
	}()
	source, err := json.UnmarshalExtended[option.PlainRuleSetCompat](content)
	if err != nil {
		return nil, E.Cause(err, "decode rule-set")
	}
	if len(source.Options.Rules) == 0 {
		return nil, E.New("empty rule-set")
	}
	var output bytes.Buffer
	err = srs.Write(&output, source.Options, DowngradeRuleSetVersion(source.Version, source.Options))
	if err != nil {
		return nil, E.Cause(err, "encode rule-set")
	}
	compiled, err := srs.Read(bytes.NewReader(output.Bytes()), false)
	if err != nil {
		return nil, E.Cause(err, "verify rule-set")
	}
	for i, ruleOptions := range compiled.Options.Rules {
		_, err = NewHeadlessRule(context.Background(), ruleOptions)
		if err != nil {
			return nil, E.Cause(err, "verify rule-set: rules[", i, "]")
		}
	}
	return output.Bytes(), nil
}

// DowngradeRuleSetVersion 返回能表达这些规则的最低 srs 版本，让旧内核也能读。
func DowngradeRuleSetVersion(version uint8, options option.PlainRuleSet) uint8 {
	if version == C.RuleSetVersion5 && !HasHeadlessRule(options.Rules, func(rule option.DefaultHeadlessRule) bool {
		return len(rule.PackageNameRegex) > 0
	}) {
		version = C.RuleSetVersion4
	}
	if version == C.RuleSetVersion4 && !HasHeadlessRule(options.Rules, func(rule option.DefaultHeadlessRule) bool {
		return rule.NetworkInterfaceAddress != nil && rule.NetworkInterfaceAddress.Size() > 0 ||
			len(rule.DefaultInterfaceAddress) > 0
	}) {
		version = C.RuleSetVersion3
	}
	if version == C.RuleSetVersion3 && !HasHeadlessRule(options.Rules, func(rule option.DefaultHeadlessRule) bool {
		return len(rule.NetworkType) > 0 || rule.NetworkIsExpensive || rule.NetworkIsConstrained
	}) {
		version = C.RuleSetVersion2
	}
	return version
}
