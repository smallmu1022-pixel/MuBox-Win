package settings

import "strings"

// DomesticProcesses is the built-in list of common Chinese desktop
// apps (exe names, lower-case). Smart-mode auto判定 (Android parity):
// these are checked direct (local IP) automatically; everything else
// defaults to proxy. A process the user changed manually
// (ManualProcesses) is never overwritten by auto判定.
var DomesticProcesses = []string{
	// 社交/办公
	"wechat.exe", "weixin.exe", "qq.exe", "tim.exe", "dingtalk.exe",
	"feishu.exe", "lark.exe", "wemeetapp.exe", "tencentmeeting.exe",
	"wxwork.exe", "qqmusic.exe", "cloudmusic.exe", "neteasecloudmusic.exe",
	// 办公/工具
	"wps.exe", "et.exe", "wpp.exe", "ksolaunch.exe", "kingsoft.exe",
	"baidunetdisk.exe", "baiduyunguanjia.exe", "thunder.exe", "xunlei.exe",
	"quark.exe", "360chrome.exe", "360se.exe", "qqbrowser.exe", "sogou.exe",
	"qqpinyin.exe", "baidushurufa.exe", "wechatdevtools.exe",
	// 视频/直播
	"iqiyi.exe", "qiyi.exe", "youku.exe", "tencentvideo.exe", "qqvideo.exe",
	"bilibili.exe", "douyin.exe", "kuaishou.exe", "xiaohongshu.exe",
	"mgtv.exe", "pptv.exe", "acfun.exe", "huya.exe", "douyu.exe",
	// 购物/生活
	"taobao.exe", "tmall.exe", "jd.exe", "pinduoduo.exe", "meituan.exe",
	"eleme.exe", "alipay.exe", "alipays.exe", "wechatpay.exe",
	"ctrip.exe", "qunar.exe", "fliggy.exe", "didi.exe", "gaode.exe",
	"amap.exe", "baidumap.exe", "58.exe", "anjuke.exe", "lianjia.exe",
	// 银行/金融
	"icbc.exe", "ccb.exe", "abchina.exe", "boc.exe", "bankcomm.exe",
	"cmbchina.exe", "psbc.exe", "pingan.exe", "eastmoney.exe", "ths.exe",
	"hexin.exe", "tdx.exe", "wind.exe",
	// 游戏/其他国内
	"wegame.exe", "steamchina.exe", "netease.exe", "blizzardchina.exe",
	"yys.exe", "genshinimpact.exe", "yuanshen.exe", "honkai.exe",
	"neteasemusic.exe", "kugou.exe", "kuwo.exe", "ximalaya.exe",
	"zhihu.exe", "weibo.exe", "toutiao.exe", "baidu.exe", "tieba.exe",
	"csdn.exe", "gitee.exe", "aliyun.exe", "tencentcloud.exe",
}

var domesticSet = func() map[string]bool {
	m := make(map[string]bool, len(DomesticProcesses))
	for _, p := range DomesticProcesses {
		m[p] = true
	}
	return m
}()

// IsDomesticProcess reports whether name is a known domestic app.
func IsDomesticProcess(name string) bool {
	return domesticSet[strings.ToLower(strings.TrimSpace(name))]
}

// ApplyAutoDirect checks domestic processes (running + installed
// apps merged by the caller) as direct.
// Manual user choices and pinned/blocked processes are untouched;
// foreign processes stay proxy by default. Returns newly added count.
func (s *Settings) ApplyAutoDirect(running []string) int {
	manual := map[string]bool{}
	for _, p := range s.ManualProcesses {
		manual[p] = true
	}
	pinned := map[string]bool{}
	for _, e := range s.ProcessExits {
		pinned[e.Process] = true
	}
	blocked := map[string]bool{}
	for _, p := range s.BlockProcesses {
		blocked[strings.ToLower(strings.TrimSpace(p))] = true
	}
	have := map[string]bool{}
	for _, p := range s.DirectProcesses {
		have[p] = true
	}
	added := 0
	for _, name := range running {
		p := strings.ToLower(strings.TrimSpace(name))
		if p == "" || !IsDomesticProcess(p) || manual[p] || pinned[p] || blocked[p] || have[p] {
			continue
		}
		s.DirectProcesses = append(s.DirectProcesses, p)
		have[p] = true
		added++
	}
	s.DirectProcesses = normalizeProcesses(s.DirectProcesses)
	s.AutoDirectDone = true
	s.AutoDirectVersion = 2
	return added
}
