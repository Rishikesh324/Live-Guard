const vscode = require('vscode')
const fs = require('node:fs/promises')
const os = require('node:os')
const path = require('node:path')
const {execFile} = require('node:child_process')
const {promisify} = require('node:util')
const run = promisify(execFile)

function pythonExecutable() {
  const configured = vscode.workspace.getConfiguration('liveGuard').get('python')
  if (configured && path.isAbsolute(configured)) return configured
  return process.platform === 'win32' ? 'python.exe' : 'python3'
}

function runReport(context, args, signal) {
  return run(pythonExecutable(), ['-I','-B','-S',context.asAbsolutePath('report.py'), ...args],
    {cwd:context.extensionPath, windowsHide:true, timeout:300000, signal})
}

function registerFileReports(context) {
  const reports = new Map()
  context.subscriptions.push(vscode.commands.registerCommand('liveGuard.fileReport', async () => {
    const selected = await vscode.window.showOpenDialog({
      title:'Choose saved Python files for a security report', openLabel:'Generate Report',
      canSelectFiles:true, canSelectFolders:false, canSelectMany:true, filters:{Python:['py']}
    })
    if (!selected?.length) return
    if (selected.some(uri => uri.scheme !== 'file' || path.extname(uri.fsPath).toLowerCase() !== '.py')) {
      return vscode.window.showErrorMessage('Choose local .py files for this report.')
    }
    try {
      await vscode.window.withProgress({location:vscode.ProgressLocation.Notification,
        title:'Generating file security report', cancellable:true}, async (_, token) => {
        const controller = new AbortController()
        const cancel = token.onCancellationRequested(() => controller.abort())
        let staging
        try {
          staging = await fs.mkdtemp(path.join(os.tmpdir(), 'live-guard-report-'))
          const selection = path.join(staging, 'selection.json')
          const htmlFile = path.join(staging, 'report.html')
          await fs.writeFile(selection, JSON.stringify(selected.map(uri => uri.fsPath)))
          await runReport(context, [selection, htmlFile, '--selected'], controller.signal)
          const [html, json] = await Promise.all([fs.readFile(htmlFile,'utf8'), fs.readFile(path.join(staging,'report.json'),'utf8')])
          if (token.isCancellationRequested) return
          const title = selected.length === 1 ? path.basename(selected[0].fsPath) : selected.length + ' files'
          const panel = vscode.window.createWebviewPanel('liveGuard.fileReport','Live Guard Report · ' + title,
            vscode.ViewColumn.Active,{enableScripts:false, localResourceRoots:[]})
          reports.set(panel, {html, json, directory:path.dirname(selected[0].fsPath)})
          panel.onDidDispose(() => reports.delete(panel))
          panel.webview.html = html.replace('<head>', `<head><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline';">`)
        } catch (error) {
          if (!token.isCancellationRequested) throw error
        } finally {
          cancel.dispose()
          if (staging) await fs.rm(staging,{recursive:true,force:true})
        }
      })
    } catch (error) {
      const reason = error.code === 'ENOENT' ? 'Check Live Guard: Python in Settings.' :
        error.killed ? 'The five-minute scan limit was reached.' : 'Check Python settings and file permissions.'
      vscode.window.showErrorMessage('Could not generate the file report. ' + reason)
    }
  }), vscode.commands.registerCommand('liveGuard.saveFileReport', async () => {
    const entry = [...reports].find(([panel]) => panel.active)
    if (!entry) return
    const report = entry[1]
    const format = await vscode.window.showQuickPick(['HTML', 'JSON'], {title:'Save this report as'})
    if (!format) return
    const ext = format.toLowerCase()
    const output = await vscode.window.showSaveDialog({saveLabel:'Save Report', filters:{[format]:[ext]},
      defaultUri:vscode.Uri.file(path.join(report.directory,'live-guard-report.' + ext))})
    if (!output) return
    if (output.scheme !== 'file' || path.extname(output.fsPath).toLowerCase() !== '.' + ext) {
      return vscode.window.showErrorMessage('Select a local .' + ext + ' file.')
    }
    let staging
    try {
      staging = await fs.mkdtemp(path.join(path.dirname(output.fsPath), '.live-guard-'))
      const temporary = path.join(staging, 'report.' + ext)
      await fs.writeFile(temporary, report[ext], 'utf8')
      await fs.rename(temporary, output.fsPath)
      vscode.window.showInformationMessage('Saved ' + path.basename(output.fsPath))
    } catch {
      vscode.window.showErrorMessage('Could not save the report. Check the destination folder and file permissions.')
    } finally {
      if (staging) await fs.rm(staging,{recursive:true,force:true})
    }
  }), {dispose:() => { for (const panel of reports.keys()) panel.dispose() }})
}

async function exportReport(context) {
  const folders = (vscode.workspace.workspaceFolders || []).filter(f => f.uri.scheme === 'file')
  const folder = folders.length === 1 ? folders[0] :
    await vscode.window.showQuickPick(folders.map(f => ({label:f.name, name:f.name, uri:f.uri})), {title:'Choose a local workspace folder'})
  if (!folder) {
    if (!folders.length) vscode.window.showInformationMessage('Open a local project folder to export a report.')
    return
  }
  const format = await vscode.window.showQuickPick(['HTML', 'JSON', 'SARIF'], {title:'Choose a report format'})
  if (!format) return
  const ext = format.toLowerCase()
  const output = await vscode.window.showSaveDialog({
    defaultUri:vscode.Uri.joinPath(folder.uri, 'live-guard-report.' + ext),
    filters:{[format]:[ext]}, saveLabel:'Save security report'
  })
  if (!output) return
  if (output.scheme !== 'file' || path.extname(output.fsPath).toLowerCase() !== '.' + ext) {
    return vscode.window.showErrorMessage('Select a local .' + ext + ' file.')
  }
  try {
    await vscode.window.withProgress({location:vscode.ProgressLocation.Notification,
      title:'Scanning saved Python files in ' + folder.name, cancellable:true}, async (_, token) => {
      const controller = new AbortController()
      const cancellation = token.onCancellationRequested(() => controller.abort())
      let staging
      try {
        staging = await fs.mkdtemp(path.join(path.dirname(output.fsPath), '.live-guard-'))
        const report = path.join(staging, 'report.' + ext)
        const {stdout} = await runReport(context,[folder.uri.fsPath,report],controller.signal)
        if (token.isCancellationRequested) return
        const summary = JSON.parse(stdout)
        await fs.rename(report, output.fsPath)
        const msg = 'Report saved. ' + summary.files + ' files parsed, ' + summary.findings + ' findings, ' +
          summary.errors + ' analysis errors.'
        const notify = summary.errors ? vscode.window.showWarningMessage : vscode.window.showInformationMessage
        notify(msg, 'Show file').then(choice => {
          if (choice) vscode.commands.executeCommand('revealFileInOS',output)
        })
      } catch (error) {
        if (!token.isCancellationRequested) throw error
      } finally {
        cancellation.dispose()
        if (staging) await fs.rm(staging,{recursive:true,force:true})
      }
    })
  } catch (error) {
    const reason = error.code === 'ENOENT' ? 'Check the Python executable and destination folder.' :
      error.killed ? 'The five-minute scan limit was reached.' : 'Check available disk space, folder permissions and Python settings.'
    vscode.window.showErrorMessage('Live Guard could not export the report. ' + reason)
  }
}

module.exports = {exportReport, pythonExecutable, registerFileReports}
