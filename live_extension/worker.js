chrome.action.onClicked.addListener(async tab => {
  try {
    await chrome.scripting.executeScript({target:{tabId:tab.id}, files:['guard.js']})
  } catch {
    await chrome.tabs.create({url:'http://127.0.0.1:51847/'})
  }
})
chrome.runtime.onMessage.addListener((msg, sender, reply) => {
  if (msg.type !== 'check' || typeof msg.source !== 'string') return
  fetch('http://127.0.0.1:51847/check', {
    method:'POST', headers:{'X-Guard':'1'}, body:msg.source, redirect:'error'
  }).then(async response => reply(response.ok ? await response.json() : {error:response.status}))
    .catch(() => reply({error:503}))
  return true
})
