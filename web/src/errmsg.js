// 后端错误消息本地化。
// 后端返回的 message 固定为简体中文或英文，这里按当前界面语言翻译后展示；
// 未匹配的消息原样返回，避免信息丢失。
const RULES = [
  { re: /^用户已存在:\s*(.*)$/, en: (m) => `User already exists: ${m}`, zh: (m) => `使用者已存在：${m}` },
  { re: /^用户不存在:\s*(.*)$/, en: (m) => `User not found: ${m}`, zh: (m) => `使用者不存在：${m}` },
  { re: /^密码错误$/, en: () => 'Wrong password', zh: () => '密碼錯誤' },
  { re: /^交易不存在:\s*(.*)$/, en: (m) => `Transaction not found: ${m}`, zh: (m) => `交易不存在：${m}` },
  { re: /^文件操作失败:\s*(.*)$/, en: (m) => `File error: ${m}`, zh: (m) => `檔案操作失敗：${m}` },
  { re: /^JSON序列化\/反序列化失败:\s*(.*)$/, en: (m) => `JSON error: ${m}`, zh: (m) => `JSON 序列化/反序列化失敗：${m}` },
  { re: /^密码哈希失败:\s*(.*)$/, en: (m) => `Password hashing failed: ${m}`, zh: (m) => `密碼雜湊失敗：${m}` },
  { re: /^其他错误:\s*(.*)$/, en: (m) => `Error: ${m}`, zh: (m) => `其他錯誤：${m}` },
  { re: /^路径ID与用户ID不一致$/, en: () => 'Path ID does not match user ID', zh: () => '路徑 ID 與使用者 ID 不一致' },
  { re: /^Usage limit exceeded$/, en: () => 'Usage limit exceeded', zh: () => '超過使用次數上限' },
  { re: /^token group for type .* already exists$/, en: () => 'A token group of this type already exists', zh: () => '已存在相同類型的 Token 組' },
]

export default function apiErr(msg, lang) {
  if (!msg || typeof msg !== 'string') return msg
  const isZh = lang === 'zh'
  for (const rule of RULES) {
    const m = rule.re.exec(msg)
    if (m) {
      const arg = m[1] || ''
      return isZh ? rule.zh(arg) : rule.en(arg)
    }
  }
  return msg
}
