export const DISCLAIMER_VERSION = 1;
export const DISCLAIMER_STORAGE_KEY = "surge.disclaimer.acceptedVersion";

export function hasAcceptedDisclaimer(): boolean {
  try {
    return localStorage.getItem(DISCLAIMER_STORAGE_KEY) === String(DISCLAIMER_VERSION);
  } catch {
    return false;
  }
}

export function acceptDisclaimer(): void {
  try {
    localStorage.setItem(DISCLAIMER_STORAGE_KEY, String(DISCLAIMER_VERSION));
  } catch { /* The acknowledgment still applies in the current session. */ }
}

export const UNOFFICIAL_BADGE_SHORT = "非官方";
export const UNOFFICIAL_BADGE_FULL = "非官方 · 社区开源";
export const SIDEBAR_UNOFFICIAL_SUBTITLE = "非官方·开源";
export const WELCOME_TITLE = "欢迎使用 Surge for Windows";
export const WELCOME_TITLE_LINUX = "欢迎使用 Surge for Linux Server";
export const WELCOME_SUBTITLE = "独立第三方 Surge 配置语法兼容客户端 · 基于 sing-box 开源内核";
export const WELCOME_SUBTITLE_LINUX = "独立第三方 Surge 配置语法兼容服务端 · 基于 sing-box 开源内核";
export const DISCLAIMER_HEADING = "重要声明：本软件与正版 Surge 无任何关系";
export const DISCLAIMER_SUMMARY = "本软件为独立开发的第三方开源社区项目，与正版 Surge / NSSurge 及其开发者 Yachen Liu 没有任何隶属、授权、赞助或合作关系。";

type DisclaimerPoint = {
  id: string;
  title: string;
  description: readonly (string | { code: string } | { emphasis: string })[];
};

export const DISCLAIMER_POINTS = [
  {
    id: "independence",
    title: "非官方独立项目",
    description: ["由社区独立发起与维护，非正版 Surge / NSSurge（iOS / macOS / tvOS）官方版本，亦未获得 Yachen Liu 授权或背书。"],
  },
  {
    id: "implementation",
    title: "不含原版代码与协议",
    description: ["不包含原版 Surge 的任何闭源代码、二进制文件或私有协议，底层代理数据面基于开源 ", { code: "sing-box" }, " 内核构建。"],
  },
  {
    id: "compatibility",
    title: "仅兼容配置语法",
    description: ["仅提供对 Surge 公开 ", { code: ".conf" }, " 与 ", { code: ".sgmodule" }, " 配置语法的解析与兼容支持，部分原版专属特性或行为可能存在差异。"],
  },
  {
    id: "trademarks",
    title: "商标归属与技术支持",
    description: [
      { code: "Surge" }, "、", { code: "NSSurge" }, " 等名称与商标均归各自权利人所有，此处提及仅用于说明语法兼容性。",
      { emphasis: "请勿" }, "就本软件的问题向正版 Surge 官方渠道寻求支持或反馈。",
    ],
  },
  {
    id: "license",
    title: "开源许可与免责",
    description: ["本软件以 MIT 许可证按“现状”（AS IS）提供，不作任何明示或暗示的担保。使用前请自行核验配置来源并遵守当地法律法规。"],
  },
] as const satisfies readonly DisclaimerPoint[];

export const WELCOME_REVIEW_HINT = "后续可随时在「设置 → 内核与关于」中重新查看本声明。";
export const WELCOME_REVIEW_HINT_LINUX = "后续可随时在「设置 → 诊断、备份与外观」中重新查看本声明。";
export const WELCOME_CHECKBOX_LABEL = "我已阅读并知晓：本软件为非官方开源项目，与正版 Surge 无任何关系";
export const WELCOME_UNCHECKED_HINT = "请先勾选上方确认框后继续";
export const WELCOME_CHECKED_HINT = "确认状态将保存在本机";
export const WELCOME_ACCEPT_BUTTON = "我已知晓，开始使用";
export const WELCOME_ACCEPT_REMINDER = `请点击「${WELCOME_ACCEPT_BUTTON}」完成确认`;
export const WELCOME_REVIEW_FOOTER = "您已确认此声明 · 可随时在「设置 → 内核与关于」回看";
export const WELCOME_REVIEW_FOOTER_LINUX = "您已确认此声明 · 可随时在「设置 → 诊断、备份与外观」回看";
