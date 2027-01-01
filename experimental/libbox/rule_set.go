package libbox

// rule_set.go —— 规则集编译（Apple 需求，service-quality #102）。

import (
	"os"
	"path/filepath"

	"github.com/sagernet/sing-box/route/rule"
	E "github.com/sagernet/sing/common/exceptions"
)

// CompileRuleSet 读 JSON 源规则集 sourcePath，编译成 srs 写到 outputPath。
//
// 配置里用 type: local、format: binary 引用输出文件。不依赖 Setup 和内核服务，可在主 App 进程调用；
// 同步执行，大列表不要放在主线程。
//
// 任何一步失败都返回错误，outputPath 原有内容不变（先写同目录临时文件，再改名替换）。
// 改名后是一个新文件，原文件上的属性（如 iOS 文件保护级别）不会保留。
func CompileRuleSet(sourcePath string, outputPath string) error {
	content, err := os.ReadFile(sourcePath)
	if err != nil {
		return E.Cause(err, "read rule-set")
	}
	compiled, err := rule.CompileRuleSet(content)
	if err != nil {
		return err
	}
	err = replaceFile(outputPath, compiled)
	if err != nil {
		return E.Cause(err, "write rule-set")
	}
	return nil
}

func replaceFile(path string, content []byte) error {
	tempFile, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*.tmp")
	if err != nil {
		return err
	}
	tempPath := tempFile.Name()
	_, err = tempFile.Write(content)
	if err == nil {
		err = tempFile.Chmod(0o644)
	}
	if err == nil {
		err = tempFile.Sync()
	}
	closeErr := tempFile.Close()
	if err == nil {
		err = closeErr
	}
	if err == nil {
		err = os.Rename(tempPath, path)
	}
	if err != nil {
		os.Remove(tempPath)
	}
	return err
}
