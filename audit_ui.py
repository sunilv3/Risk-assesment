import re

with open('templates/infosec_platform.html', 'r', encoding='utf-8') as f:
    html = f.read()

panes = re.findall(r'id="pane-(\w+)"', html)
print('=== PANE IDs IN HTML ===')
for p in sorted(panes):
    print(f'  pane-{p}')

js_panes = set(re.findall(r'getElementById\("pane-(\w+)"\)', html))
js_panes_sq = set(re.findall(r"getElementById\('pane-(\w+)'\)", html))
all_js = js_panes | js_panes_sq

print()
print('=== PANES REFERENCED IN JS ===')
for p in sorted(all_js):
    print(f'  pane-{p}')

print()
print('=== IN HTML BUT NOT IN JS ===')
for p in sorted(panes):
    if p not in all_js:
        print(f'  pane-{p}')

print()
print('=== IN JS BUT NOT IN HTML ===')
for p in sorted(all_js):
    if p not in panes:
        print(f'  pane-{p}')
