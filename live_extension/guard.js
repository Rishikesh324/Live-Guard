(() => {
  const injected = !!globalThis.chrome?.runtime?.id
  const localEditor = location.origin === 'http://127.0.0.1:51847'
  if (injected && localEditor) {
    document.querySelector('#code')?.focus()
    return
  }
  if (injected && globalThis.stopLiveGuard) {
    globalThis.stopLiveGuard()
    return
  }
  function element(tag, text) {
    const node = document.createElement(tag)
    node.textContent = text
    return node
  }
  function button(label, action) {
    const node = element('button', label)
    node.onclick = action
    return node
  }
  let editor, results, timer, revision = 0
  const events = new AbortController()
  const options = {signal:events.signal}
  function gutter(items = []) {
    if (injected) return
    const lines = document.querySelector('#lines')
    const marked = new Set(items.map(item => item.line))
    lines.replaceChildren(...editor.value.split('\n').map((_, index) => {
      const number = element('div', index + 1)
      if (marked.has(index + 1)) number.className = 'mark'
      return number
    }))
    lines.scrollTop = editor.scrollTop
  }
  function jump(line) {
    const rows = editor.value.split('\n')
    const start = rows.slice(0,line-1).join('\n').length + Number(line > 1)
    editor.focus()
    editor.setSelectionRange(start, start + rows[line-1].length)
    editor.scrollTop = Math.max(0,(line-4)*25)
  }
  function render(data, source) {
    if (data.error) {
      results.textContent = data.error === 413 ? 'File exceeds 256 KB.' :
        'Review unavailable. Start the local service with python live_guard.py, then retry.'
      results.append(button('Retry', schedule))
      return
    }
    if (data.pending) {
      results.textContent = 'Waiting for valid Python near line ' + data.pending + '. Review paused.'
      return
    }
    gutter(data.items)
    results.textContent = data.items.length ? data.items.length + ' potential issue(s)' :
      'No matches in the nine local checks.'
    for (const item of data.items) {
      const card = element('article','')
      card.style.cssText = 'margin:16px 0;padding:16px;background:white;border:1px solid #d6dfe9;border-radius:10px;overflow-wrap:anywhere'
      const label = element('b',item.severity)
      label.style.color = '#a43d19'
      card.append(label, button('Line ' + item.line, () => jump(item.line)),
        element('h3',item.title), element('p',item.owasp), element('p',item.detail), element('b','Suggested guardrail'),
        element('p',item.advice))
      if (item.patch) {
        const preview = element('details','')
        const code = element('pre',item.patch.code)
        code.style.overflow = 'auto'
        preview.append(element('summary','Preview proposed code'),element('p',item.patch.preview),code,
          button('Apply change', () => {
            if (editor.value !== source || editor.readOnly || editor.disabled) return schedule()
            editor.focus()
            editor.select()
            if (!document.execCommand('insertText',false,item.patch.code)) {
              editor.value = item.patch.code
              editor.dispatchEvent(new Event('input',{bubbles:true}))
            }
            schedule()
          }))
        card.append(preview)
      }
      results.append(card)
    }
  }
  function schedule() {
    clearTimeout(timer)
    const current = ++revision
    gutter()
    results.textContent = editor.value.trim() ? 'Checking…' : 'Start typing to review your Python code.'
    if (!editor.value.trim()) return
    timer = setTimeout(async () => {
      const source = editor.value
      let data
      try {
        if (injected) data = await chrome.runtime.sendMessage({type:'check',source})
        else {
          const response = await fetch('/check',{method:'POST',headers:{'X-Guard':'1'},body:source})
          data = response.ok ? await response.json() : {error:response.status}
        }
      } catch { data = {error:503} }
      if (current === revision && editor.value === source) render(data || {error:503},source)
    },350)
  }
  function attach(target) {
    editor = target
    editor.addEventListener('input',schedule,options)
    schedule()
  }
  if (injected) {
    const host = element('div','')
    host.style.cssText = 'all:initial;position:fixed;right:12px;top:64px;z-index:2147483647'
    const panel = host.attachShadow({mode:'closed'})
    const box = element('section','')
    box.style.cssText = 'width:320px;max-height:75vh;overflow:auto;padding:18px;border-radius:12px;background:#eff5fa;color:#19283d;font:14px/1.5 system-ui;box-shadow:0 6px 32px #0005'
    globalThis.stopLiveGuard = () => {
      events.abort()
      clearTimeout(timer)
      revision++
      host.remove()
      delete globalThis.stopLiveGuard
    }
    results = element('div','Click a plain Python text area to begin. Rich editors and embedded frames require separate support.')
    const link = element('a','Open offline editor')
    link.href = 'http://127.0.0.1:51847/'
    link.target = '_blank'
    link.rel = 'noopener noreferrer'
    box.append(element('strong','Live Guard  '),button('Close',globalThis.stopLiveGuard),results,link)
    panel.append(box)
    document.documentElement.append(host)
    document.addEventListener('click', event => {
      if (!editor && event.target instanceof HTMLTextAreaElement &&
          !event.target.closest('.monaco-editor,.CodeMirror,.ace_editor,.cm-editor')) attach(event.target)
    },{capture:true,...options})
  } else {
    results = document.querySelector('#results')
    attach(document.querySelector('#code'))
    editor.addEventListener('scroll',() => document.querySelector('#lines').scrollTop = editor.scrollTop)
    editor.addEventListener('keydown',event => {
      if (event.key === 'Tab' && !event.shiftKey) {
        event.preventDefault()
        document.execCommand('insertText',false,'    ')
      }
    })
    document.querySelector('#example').onclick = () => {
      if (editor.value && !confirm('Replace the current text with the example?')) return
      editor.value = 'from openai import OpenAI\n\nclient = OpenAI(api_key="demo-key-only")\n'
      schedule()
    }
    document.querySelector('#save').onclick = () => {
      const link = element('a','')
      link.href = URL.createObjectURL(new Blob([editor.value],{type:'text/plain'}))
      link.download = 'main.py'
      link.click()
      setTimeout(() => URL.revokeObjectURL(link.href),1000)
    }
  }
})()
