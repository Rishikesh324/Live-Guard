const vscode = require('vscode')
const fs = require('node:fs/promises')
const path = require('node:path')
const {execFile} = require('node:child_process')
const {promisify} = require('node:util')
const run = promisify(execFile)

function pythonExecutable() {
  return vscode.workspace.getConfiguration('liveGuard').get('python') ||
    (process.platform === 'win32' ? 'python.exe' : 'python3')
}

async function exportReport(context) {
  const folders = (vscode.workspace.workspaceFolders || []).filter(f => f.uri.scheme === 'file')
  const folder = folders.length === 1 ? folders[0] :
    await vscode.window.showQuickPick(folders.map(f => ({label:f.name, name:f.name, uri:f.uri})), {title:'Choose a local workspace folder'})
  if (!folder) {
    if (!folders.length) vscode.window.showInformationMessage('Open a local project folder to export a report.')
    return
  }
  const format = await vscode.window.showQuickPick(['HTML', 'JSON'], {title:'Choose a report format'})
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
        const {stdout} = await run(pythonExecutable(), ['-I','-B','-S',context.asAbsolutePath('report.py'),folder.uri.fsPath,report],
          {cwd:context.extensionPath, windowsHide:true, timeout:300000, signal:controller.signal})
        if (token.isCancellationRequested) return
        const summary = JSON.parse(stdout)
        await fs.rename(report, output.fsPath)
        const msg = 'Report saved. ' + summary.files + ' files parsed, ' + summary.findings + ' findings, ' +
          summary.errors + ' analysis errors.'
        vscode.window.showInformationMessage(msg, 'Show file').then(choice => {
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

module.exports = {exportReport, pythonExecutable}
