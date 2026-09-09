// 跨窗口数据变更通知：用户页操作成功后广播，服务器页（若打开）收到后立即刷新。
// 不同浏览器/无 BroadcastChannel 时由服务器页自身的轮询兜底。
const BC_NAME = 'webcrypto-refresh'

export function broadcastDataChanged() {
  try {
    if (typeof BroadcastChannel !== 'undefined') {
      const bc = new BroadcastChannel(BC_NAME)
      bc.postMessage('changed')
      bc.close()
    }
  } catch (e) { /* 忽略：某些环境禁用 */ }
}

export const DATA_CHANNEL_NAME = BC_NAME
