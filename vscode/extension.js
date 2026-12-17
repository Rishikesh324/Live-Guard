const vscode = require('vscode')
const {createReview} = require('./review')
const { execFile } = require('node:child_process')

const {exportReport, pythonExecutable, registerFileReports} = require('./project')

function activate(context) {
  registerFileReports(context)
  const diagnostics = vscode.languages.createDiagnosticCollection('Live Guard')
  const status = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Left, 30)
  status.command = 'liveGuard.review.focus'
  status.tooltip = 'Open the security review for this file'
  const jobs = new Map()
  const waiting = new Map()
  let running = 0

  function dispatch() {
    while (running < 2 && waiting.size) {
      const focused = vscode.window.activeTextEditor?.document
      const doc = waiting.has(focused) ? focused : waiting.keys().next().value
      const start = waiting.get(doc)
      waiting.delete(doc)
      start()
    }
  }
  const refreshReview = createReview(context,jobs)

  function refresh() {
    refreshReview()
    const job = jobs.get(vscode.window.activeTextEditor?.document)
    if (!job) return status.hide()
    status.text = '$(shield) Live Guard · ' + job.label
    status.show()
  }

  function clear(doc) {
    const job = jobs.get(doc)
    if (!job) return
    jobs.delete(doc)
    waiting.delete(doc)
    clearTimeout(job.timer)
    job.child?.kill()
    diagnostics.delete(doc.uri)
    refresh()
  }

  function schedule(doc, delay = 350) {
    clear(doc)
    if (doc.languageId !== 'python' || !['file', 'untitled'].includes(doc.uri.scheme)) return
    const job = {version:doc.version, label:'Checking…', fixes:[]}
    jobs.set(doc, job)
    refresh()
    job.timer = setTimeout(() => {
      waiting.set(doc, start)
      dispatch()
    }, delay)

    function start() {
      if (jobs.get(doc) !== job || doc.isClosed) return
      const source = doc.getText()
      if (Buffer.byteLength(source) > 262144) {
        job.label = 'Skipped · over 256 KB'
        return refresh()
      }
      const python = pythonExecutable()
      const script = context.asAbsolutePath('check.py')
      running++
      job.child = execFile(python, ['-I','-B','-S',script], {
        cwd:context.extensionPath, windowsHide:true, timeout:10000, maxBuffer:8388608
      }, (error, output) => {
        running--
        dispatch()
        if (jobs.get(doc) !== job || doc.version !== job.version || doc.isClosed) return
        job.child = undefined
        if (error) {
          job.label = error.code === 'ENOENT' ? 'Set Live Guard: Python in Settings' : 'Analysis failed · check Python or file size'
          return refresh()
        }
        let result
        try { result = JSON.parse(output) }
        catch { job.label = 'Invalid analyzer response'; return refresh() }
        job.items = result.items
        const findings = result.items.map(item => {
          const line = doc.lineAt(item.line - 1)
          const range = line.range.with({start:line.range.start.translate(0,line.firstNonWhitespaceCharacterIndex)})
          const severity = item.severity === 'CRITICAL' ? vscode.DiagnosticSeverity.Error :
            ['REVIEW','LOW'].includes(item.severity) ? vscode.DiagnosticSeverity.Information : vscode.DiagnosticSeverity.Warning
          const message = item.title + ' (' + item.severity + ')\n' + item.owasp + '\n' + item.detail + '\n\nSuggested guardrail\n' + item.advice +
            (item.patch ? '\n\n' + item.patch.preview : '')
          const diagnostic = new vscode.Diagnostic(range, message, severity)
          diagnostic.source = 'Live Guard'
          diagnostic.code = item.rule
          if (item.flow) {
            diagnostic.relatedInformation = item.flow.map(number =>
              new vscode.DiagnosticRelatedInformation(
                new vscode.Location(doc.uri,doc.lineAt(number-1).range),
                'Input flow · line ' + number))
          }
          if (item.patch) job.fixes.push({diagnostic,patch:item.patch})
          return diagnostic
        })
        diagnostics.set(doc.uri, findings)
        job.label = result.error ? result.error : result.pending ? 'Waiting for valid Python near line ' + result.pending :
          findings.length + (findings.length === 1 ? ' finding' : ' findings')
        refresh()
      })
      job.child.stdin?.on('error', () => {}) // Process exit reports a failed or cancelled check.
      job.child.stdin?.end(source)
    }
  }

  const provider = {
    provideCodeActions(doc, range) {
      const job = jobs.get(doc)
      if (!job || job.version !== doc.version) return []
      return job.fixes.filter(f => f.diagnostic.range.intersection(range)).map(({diagnostic,patch}) => {
        const action = new vscode.CodeAction('Live Guard · ' + patch.preview.split('. ')[0], vscode.CodeActionKind.QuickFix)
        action.diagnostics = [diagnostic]
        action.edit = new vscode.WorkspaceEdit()
        const last = doc.lineAt(doc.lineCount - 1).range.end
        action.edit.replace(doc.uri, new vscode.Range(new vscode.Position(0,0),last), patch.code)
        return action
      })
    }
  }
  context.subscriptions.push(diagnostics, status,
    {dispose:() => { for (const doc of jobs.keys()) clear(doc) }},
    vscode.languages.registerCodeActionsProvider('python',provider,{providedCodeActionKinds:[vscode.CodeActionKind.QuickFix]}),
    vscode.workspace.onDidOpenTextDocument(doc => schedule(doc)),
    vscode.workspace.onDidChangeTextDocument(event => {
      if (event.contentChanges.length) schedule(event.document)
    }),
    vscode.workspace.onDidCloseTextDocument(clear),
    vscode.window.onDidChangeActiveTextEditor(refresh),
    vscode.commands.registerCommand('liveGuard.check', () => {
      const doc = vscode.window.activeTextEditor?.document
      if (doc) schedule(doc,0)
    }),
    vscode.commands.registerCommand('liveGuard.report', () => exportReport(context))
  )
  for (const doc of vscode.workspace.textDocuments) schedule(doc)
}

module.exports = {activate}
