const vscode = require('vscode')
const {explain} = require('./assistant')

function row(label, icon, command, args = []) {
  const node = new vscode.TreeItem(label)
  node.iconPath = new vscode.ThemeIcon(icon)
  if (command) node.command = {command,title:label,arguments:args}
  return node
}

function createReview(context, jobs) {
  const changed = new vscode.EventEmitter()
  const pages = new Map()
  let sequence = 0
  const tree = vscode.window.createTreeView('liveGuard.review',{
    treeDataProvider:{
      onDidChangeTreeData:changed.event,
      getTreeItem:node => node,
      getChildren(node) {
        if (node) return node.children || []
        const doc = vscode.window.activeTextEditor?.document
        const job = jobs.get(doc)
        const scanFiles = row('Scan files and view report…','files','liveGuard.fileReport')
        if (!job) return [scanFiles]
        const order = ['CRITICAL','HIGH','MEDIUM','LOW','REVIEW']
        const items = [...(job.items || [])].sort((a,b) => order.indexOf(a.severity) - order.indexOf(b.severity))
        return [scanFiles, ...items.map(item => {
          const entry = {doc,job,item}
          const icon = {CRITICAL:'error',HIGH:'warning',MEDIUM:'warning',REVIEW:'git-branch'}[item.severity] || 'info'
          const titles = {'LLM-SEC-001':'Key in source',FLOW:'Prompt input','AGENT-001':'Agent input'}
          const parent = row(titles[item.rule] || item.title,icon)
          const color = {CRITICAL:'errorForeground',HIGH:'editorWarning.foreground',MEDIUM:'editorWarning.foreground'}[item.severity]
          if (color) parent.iconPath = new vscode.ThemeIcon(icon,new vscode.ThemeColor(color))
          parent.description = 'L' + item.line + '  ' + item.severity.toLowerCase()
          parent.tooltip = item.owasp + '\n' + item.detail + '\n\n' + item.advice
          parent.collapsibleState = vscode.TreeItemCollapsibleState.Collapsed
          parent.children = []
          const lines = item.flow || [item.line]
          lines.forEach((line,index) => {
            const label = lines.length === 1 ? 'Go to finding' :
              index === 0 ? 'External input' : index === lines.length-1 ?
                (item.rule === 'AGENT-001' ? 'Agent call' : 'Model request') : 'Assignment'
            const step = row(label,lines.length === 1 ? 'go-to-file' : 'arrow-right','liveGuard.jump',[entry,line])
            step.description = 'L' + line
            parent.children.push(step)
          })
          parent.children.push(row('Why this matters','book','liveGuard.guide',[entry]))
          if (item.patch) parent.children.push(row('Preview fix','diff','liveGuard.preview',[entry]))
          parent.children.push(row('Ask local model','comment','liveGuard.explain',[entry]))
          parent.children.push(row('Explain with source lines\u2026','code','liveGuard.explain',[entry,true]))
          return parent
        })]
      }
    }
  })

  function current({doc,job}) {
    return jobs.get(doc) === job && doc.version === job.version && !doc.isClosed
  }
  function page(name,text,entry) {
    const uri = vscode.Uri.parse('live-guard:/review-' + (++sequence) + '/' + name)
    pages.set(uri.toString(),{text,entry})
    return uri
  }
  function command(name,run) {
    return vscode.commands.registerCommand('liveGuard.' + name,(entry,...args) => {
      if (entry && current(entry)) return run(entry,...args)
      return vscode.window.showInformationMessage('Select the finding again after the latest check.')
    })
  }
  context.subscriptions.push(tree,changed,
    vscode.workspace.registerTextDocumentContentProvider('live-guard',{
      provideTextDocumentContent:uri => pages.get(uri.toString())?.text || 'Reopen the finding for a fresh review.'
    }),
    vscode.workspace.onDidCloseTextDocument(doc => pages.delete(doc.uri.toString())),
    command('jump',async ({doc},line) => {
      const editor = await vscode.window.showTextDocument(doc)
      const range = doc.lineAt(line-1).range
      editor.selection = new vscode.Selection(range.start,range.end)
      editor.revealRange(range,vscode.TextEditorRevealType.InCenterIfOutsideViewport)
    }),
    command('guide',({item}) => vscode.window.showTextDocument(page('Guardrail.txt',
      [item.title,item.rule + ' · ' + item.severity,item.owasp,item.owasp_2025 && 'Legacy mapping: ' + item.owasp_2025,item.detail,item.advice,item.patch?.preview].filter(Boolean).join('\n\n')),
      {viewColumn:vscode.ViewColumn.Beside,preserveFocus:true})),
    command('preview',entry => vscode.commands.executeCommand('vscode.diff',entry.doc.uri,
      page('Proposed.py',entry.item.patch.code,entry),'Live Guard · Proposed fix',
      {viewColumn:vscode.ViewColumn.Beside})),
    vscode.commands.registerCommand('liveGuard.applyPreview',async uri => {
      const selected = uri || vscode.window.activeTextEditor?.document.uri
      const entry = pages.get(selected?.toString())?.entry
      if (!entry || !current(entry)) {
        return vscode.window.showInformationMessage('Open a fresh fix preview from the current file.')
      }
      const {doc,item} = entry
      const editor = await vscode.window.showTextDocument(doc,{viewColumn:vscode.ViewColumn.One})
      if (!current(entry)) return vscode.window.showInformationMessage('The source changed. Preview the fix again.')
      const end = doc.lineAt(doc.lineCount-1).range.end
      const applied = await editor.edit(edit => edit.replace(new vscode.Range(0,0,end.line,end.character),item.patch.code))
      if (!applied) return vscode.window.showWarningMessage('The edit could not be applied. Refresh the preview.')
      vscode.window.showInformationMessage(item.patch.preview)
    }),
    command('explain',(entry,includeSource) => vscode.window.withProgress({
      location:vscode.ProgressLocation.Notification,title:'Preparing local guidance',cancellable:true
    },async (_,token) => {
      const settings = vscode.workspace.getConfiguration('liveGuard')
      const provider = settings.get('assistant')
      const controller = new AbortController()
      const cancel = token.onCancellationRequested(() => controller.abort())
      try {
        let excerpt = ''
        if (includeSource) {
          const lines = (entry.item.flow || [entry.item.line]).slice(-8)
          excerpt = lines.map(n => n + ' | ' + entry.doc.lineAt(n - 1).text.slice(0, 400)).join('\n')
          const confirmed = await vscode.window.showWarningMessage('Send these lines to ' + provider + ' on this computer?',
            {modal:true, detail:excerpt}, 'Send lines')
          if (confirmed !== 'Send lines' || !current(entry) || token.isCancellationRequested) return
        }
        const text = await explain(provider,settings.get('model'),entry.item,controller.signal,excerpt)
        if (current(entry) && !token.isCancellationRequested) {
          await vscode.window.showTextDocument(page('Local-suggestion.txt',text),
            {viewColumn:vscode.ViewColumn.Beside,preserveFocus:true})
        }
      } catch {
        if (!token.isCancellationRequested) vscode.window.showWarningMessage(
          'Start ' + provider + ' with a local model and check Live Guard settings. Built-in checks work independently.')
      } finally { cancel.dispose() }
    }))
  )
  return () => {
    const doc = vscode.window.activeTextEditor?.document
    const job = jobs.get(doc)
    tree.message = job ? doc.uri.path.split('/').pop() + ' · ' + job.label : undefined
    tree.badge = job?.items?.length ? {value:job.items.length,tooltip:'Findings in this file'} : undefined
    changed.fire()
  }
}
module.exports = {createReview}
