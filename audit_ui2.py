import re

with open('templates/infosec_platform.html', 'r', encoding='utf-8') as f:
    html = f.read()

# Find all getElementById calls
get_elems = re.findall(r'getElementById\(["\']([^"\']+)["\']\)', html)

# Find all div IDs
div_ids = set(re.findall(r'id=["\']([^"\']+)["\']', html))

# Check content-refilling IDs
content_ids = set()
for g in get_elems:
    if any(x in g for x in ['content', 'body', 'list', 'display', 'table', 'chart', 'recs', 'status', 'total']):
        content_ids.add(g)

print('=== CONTENT ELEMENTS REFERENCED IN JS ===')
for c in sorted(content_ids):
    if c not in div_ids:
        print(f'  [MISSING] {c}')
    else:
        print(f'  [OK] {c}')
