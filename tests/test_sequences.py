from random import Random

from llm_sast.detector import detect
from llm_sast.parser import parse_source


def literal(value):
    return "input()" if value else "'fixed'"


def check_sequence(seed):
    random = Random(seed)
    lines = ["cells=[]", "alias=cells"]
    bits = []
    for _ in range(25):
        op = random.randrange(7)
        value = bool(random.randrange(2))
        index = random.randint(-len(bits), len(bits))
        dst = random.choice(["cells", "alias"])
        if op == 0 or not bits:
            lines.append(f"{dst}.append({literal(value)})")
            bits.append(value)
        elif op == 1:
            lines.append(f"{dst}.reverse()")
            bits.reverse()
        elif op == 2:
            lines.append(f"{dst}.insert({index}, {literal(value)})")
            bits.insert(index, value)
        elif op == 3:
            end = random.randint(-len(bits), len(bits))
            lines.append(f"del {dst}[{index}:{end}]")
            del bits[index:end]
        elif op == 4:
            lines.append(f"{dst}.extend([{literal(value)}, {literal(not value)}])")
            bits.extend([value, not value])
        elif op == 5:
            end = random.randint(-len(bits), len(bits))
            lines.append(f"{dst}[{index}:{end}]=[{literal(value)}]")
            bits[index:end] = [value]
        else:
            index = min(index, len(bits) - 1)
            lines.append(f"{dst}.pop({index})")
            bits.pop(index)
    first = len(lines) + 1
    for i in range(len(bits)):
        lines.append(f'client.responses.create(instructions=cells[{i}])')
    result = detect([parse_source("\n".join(lines))])
    assert not result.errors
    observed = {f.line_number - first for f in result.findings_by_rule().get("LLM-SEC-002", [])}
    assert observed == {i for i, b in enumerate(bits) if b}, (seed, observed, bits)


def test_list_edits_against_independent_boolean_sequences():
    # No generated source is executed. Keep the reference list of flags in
    # this test and send only the matching Python syntax to the analyzer.
    for seed in range(300):
        check_sequence(seed)
