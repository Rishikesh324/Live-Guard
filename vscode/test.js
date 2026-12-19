const vscode = require('vscode')
const assert = require('node:assert/strict')

async function until(check, description = 'Live Guard diagnostics') {
  const deadline = Date.now() + 10000
  do {
    const value = await check()
    if (value) return value
    await new Promise(resolve => setTimeout(resolve,100))
  } while (Date.now() < deadline)
  throw Error('Timed out waiting for ' + description)
}

const source = [
  'from openai import OpenAI',
  '',
  '# Fictional key for review. This example does not need to run.',
  'client = OpenAI(api_key="demo-key-only")',
  'question = input("Question: ")',
  'prompt = f"Summarize: {question}"',
  'messages = [{"role": "user", "content": prompt}]',
  'reply = client.chat.completions.create(model="example", messages=messages)',
  ''
].join('\n')

exports.run = async function () {
  const doc = await vscode.workspace.openTextDocument({language:'python', content:source})
  const editor = await vscode.window.showTextDocument(doc)
  await vscode.commands.executeCommand('liveGuard.check')
  const commands = await vscode.commands.getCommands(true)
  assert(commands.includes('liveGuard.fileReport') && commands.includes('liveGuard.saveFileReport'))
  const findings = () => vscode.languages.getDiagnostics(doc.uri).filter(d => d.source === 'Live Guard')
  const key = () => findings().find(d => d.message.includes('Hardcoded API Key'))
  await until(key)
  assert(key().message.includes('LLM02:2026'))
  assert(findings().some(d => d.message.includes('LLM06:2026 Unbounded Consumption')))
  assert(findings().some(d => d.message.includes('External input')))
  const flow = findings().find(d => d.code === 'FLOW')
  assert.deepEqual(flow.relatedInformation.map(step => step.location.range.start.line),[4,5,6,7])
  // Diagnostics and the editor's action provider can become visible on different turns.
  const revision = doc.version
  const fix = await until(async () => {
    assert.equal(doc.version, revision, 'Document changed before the quick fix was requested')
    const diagnostic = key()
    if (!diagnostic) return
    const actions = await vscode.commands.executeCommand(
      'vscode.executeCodeActionProvider', doc.uri, diagnostic.range, 'quickfix')
    return actions?.find(a => a.edit && a.title.startsWith('Live Guard') && a.title.includes('OPENAI_API_KEY'))
  }, 'Live Guard credential quick fix for the current revision')
  assert.equal(doc.version, revision, 'Refusing to apply an edit for a stale document')
  assert(await vscode.workspace.applyEdit(fix.edit))
  await until(() => !key() && findings().length > 0)
  assert(doc.getText().includes('os.environ["OPENAI_API_KEY"]'))
  await editor.edit(edit => edit.insert(new vscode.Position(0,0),'('))
  await until(() => findings().length === 0)
  await editor.edit(edit => edit.delete(new vscode.Range(0,0,0,1)))
  await until(() => findings().length > 0)
  const replace = text => editor.edit(edit => edit.replace(
    new vscode.Range(doc.positionAt(0),doc.positionAt(doc.getText().length)), text))
  const overwrite = "topic = input()\ntopic = 'weather'\nclient.responses.create(input=f'Explain {topic}')"
  await replace("import openai\n" + overwrite)
  await until(() => findings().some(d => d.code === 'LLM-SEC-009'))
  assert(!findings().some(d => ['LLM-SEC-002','LLM-SEC-004','FLOW'].includes(d.code)))
  await replace("topic = input()\nif flag:\n    topic = 'weather'\nclient.responses.create(instructions=topic)")
  await until(() => findings().some(d => d.code === 'LLM-SEC-002'))
  const instruction = findings().find(d => d.code === 'LLM-SEC-002')
  assert.deepEqual(instruction.relatedInformation.map(step => step.location.range.start.line), [0, 3])
  const loop = [
    'import openai, httpx',
    "current = previous = 'fixed'",
    'while True:',
    '    client.responses.create(input=previous, max_output_tokens=32)',
    '    previous = current',
    '    current = httpx.get(url).text'
  ].join('\n')
  await replace(loop)
  await until(() => findings().some(d => d.code === 'LLM-SEC-004'))
  const indirect = findings().find(d => d.code === 'LLM-SEC-004')
  assert.deepEqual(indirect.relatedInformation.map(step => step.location.range.start.line), [5, 4, 3])
  assert(findings().some(d => d.code === 'LLM-SEC-009'))
  await replace(loop + '\n    break')
  await until(() => findings().length === 0)
  const aliases = [
    'class State: pass',
    'obj = State()',
    'obj.values = {}',
    'alias = obj.values',
    "alias['policy'] = input()",
    "client.responses.create(instructions=obj.values['policy'])"
  ]
  await replace(aliases.join('\n'))
  await until(() => findings().some(d => d.code === 'LLM-SEC-002'))
  const field = findings().find(d => d.code === 'LLM-SEC-002')
  assert.deepEqual(field.relatedInformation.map(step => step.location.range.start.line), [4, 5])
  aliases.splice(5, 0, "alias['policy'] = 'fixed'")
  await replace(aliases.join('\n'))
  await until(() => findings().length === 0)
  const inherited = [
    'class Base:',
    '    @property',
    '    def prompt(self): return self.text',
    '    @prompt.setter',
    '    def prompt(self, value): self.text = value',
    '    def read(self): return self.prompt',
    'class Draft(Base):',
    '    def read(self): return super().read()',
    'draft = Draft()',
    'read = draft.read',
    'draft.prompt = input()',
    'client.responses.create(instructions=read())'
  ]
  await replace(inherited.join('\n'))
  await until(() => findings().some(d => d.code === 'LLM-SEC-002' && d.range.start.line === 11))
  inherited.splice(11, 0, "draft.prompt = 'fixed'")
  await replace(inherited.join('\n'))
  await until(() => findings().length === 0)
  const cleanup = [
    'from contextlib import ExitStack',
    'class Base:',
    '    def save(self, x): self.prompt = x',
    'class Writer(Base):',
    '    def register(self, stack):',
    '        stack.callback(super().save, input())',
    'writer = Writer()',
    'with ExitStack() as stack:',
    '    writer.register(stack)',
    '    client.responses.create(instructions=writer.prompt)',
    'client.responses.create(instructions=writer.prompt)'
  ].join('\n')
  await replace(cleanup)
  const alerts = () => findings().filter(d => d.code === 'LLM-SEC-002')
  await until(() => alerts().some(d => d.range.start.line === 10))
  assert.deepEqual(alerts().map(d => d.range.start.line), [10])
  assert.deepEqual(alerts()[0].relatedInformation.map(step => step.location.range.start.line), [5, 2, 10])
  await replace(cleanup.replace('input()', "'fixed'"))
  await until(() => findings().length === 0)
  await vscode.commands.executeCommand('workbench.action.revertAndCloseActiveEditor')
  if (process.env.LIVE_GUARD_TEST_MARKER) {
    require('node:fs').writeFileSync(process.env.LIVE_GUARD_TEST_MARKER,'passed')
  }
  console.log('LIVE_GUARD_TEST_PASSED')
}
