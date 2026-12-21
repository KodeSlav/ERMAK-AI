#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""🪓 brain-sync.py — синхронизатор мозга: frontmatter + индексы папок + хаб ЕРМАК AI.

После записи в мозг запускать: python3 bin/brain-sync.py
Проверка без записи:      python3 bin/brain-sync.py --check

Что делает:
  1. каждой заметке — frontmatter (title/type/created/updated/related)
  2. каждой папке — _index.md со ссылками на все её заметки
  3. пересобирает хаб ЕРМАК AI.md (ссылки на все мои заметки)
Идемпотентен: повторный запуск ничего не меняет.
"""
import os, re, sys, datetime

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', 'ermak-brain'))
CHECK = '--check' in sys.argv
TODAY = datetime.date.today().isoformat()

LAYER_BY_TOP = {'Знания': 'знание', 'Грабли': 'грабля', 'Проекты': 'проект',
                'Сессии': 'сессия', '_meta': 'мета', 'Братство': 'братство'}
MY_IN_ZNANIA = ('Знания/Инфра', 'Знания/Шаблоны')
HUB = 'ЕРМАК AI.md'

def notes_of(folder):
    return sorted(f[:-3] for f in os.listdir(folder)
                  if f.endswith('.md') and f not in ('_index.md', 'index.md'))

def index_path(folder):
    # регистронезависимо: _index.md / _INDEX.md / index.md / INDEX.md
    for f in sorted(os.listdir(folder)):
        if f.lower() in ('_index.md', 'index.md'):
            return os.path.join(folder, f)
    return os.path.join(folder, '_index.md')

def rel(p):
    return os.path.relpath(p, ROOT).replace(os.sep, '/')

def split_fm(t):
    if t.startswith('---'):
        e = t.find('\n---', 3)
        if e > 0:
            return t[3:e], t[e+4:]
    return None, t

def fm_keys(head):
    return set(re.findall(r'^([A-Za-z_][\w-]*):', head, re.M)) if head else set()

def title_of(path, body):
    m = re.search(r'^#\s+(.+)$', body, re.M)
    if m:
        t = re.sub(r'^[\U0001F300-\U0001FAFF\s]+', '', m.group(1)).strip()
        if t:
            return t
    return os.path.basename(path)[:-3]

def q(s):
    return '"' + s.replace('\\', '\\\\').replace('"', '\\"') + '"'

def layer_of(relpath):
    if os.path.basename(relpath) in ('_index.md', 'index.md'):
        return 'индекс'
    return LAYER_BY_TOP.get(relpath.split('/')[0], 'заметка')

def is_mine(relpath):
    top = relpath.split('/')[0]
    if top != 'Знания':
        return True
    return any(relpath.startswith(d + '/') for d in MY_IN_ZNANIA)

stats = {'notes': 0, 'props': 0, 'fm': 0, 'idx_links': 0, 'idx_new': 0,
         'idx': 0, 'idx_subs': 0, 'idx_norm': 0, 'hub': False}

# ---------- 1. frontmatter ----------
all_notes = []
for dp, dn, fn in os.walk(ROOT):
    dn[:] = [d for d in dn if not d.startswith('.')]
    for f in sorted(fn):
        if not f.endswith('.md'):
            continue
        p = os.path.join(dp, f)
        rp = rel(p)
        all_notes.append(rp)
        stats['notes'] += 1
        t = open(p, encoding='utf-8').read()
        head, body = split_fm(t)
        keys = fm_keys(head)
        add = []
        if 'title' not in keys:
            add.append('title: ' + q(title_of(p, body)))
        if 'type' not in keys:
            add.append('type: ' + layer_of(rp))
        if 'created' not in keys:
            add.append('created: ' + datetime.date.fromtimestamp(os.path.getmtime(p)).isoformat())
        if 'updated' not in keys:
            add.append('updated: ' + TODAY)
        folder = os.path.dirname(p)
        idx = index_path(folder)
        if idx == p:
            # сам индекс ссылается на индекс родителя
            parent = os.path.dirname(folder)
            pidx = index_path(parent) if os.path.isdir(parent) and parent.startswith(ROOT) else None
            target = rel(pidx)[:-3] if pidx and pidx != p else None
        else:
            target = rel(idx)[:-3]
        if target and 'related' not in keys:
            add.append('related: ' + q('[[' + target + ']]'))
        if not add:
            continue
        stats['props'] += len(add)
        if head is None:
            new = '---\n' + '\n'.join(add) + '\n---\n\n' + t
            stats['fm'] += 1
        else:
            new = '---\n' + head.rstrip('\n') + '\n' + '\n'.join(add) + '\n---' + body
        if not CHECK:
            open(p, 'w', encoding='utf-8').write(new)

# ---------- 2. индексы папок ----------
for dp, dn, fn in os.walk(ROOT):
    dn[:] = [d for d in dn if not d.startswith('.')]
    ns = notes_of(dp)
    idx = index_path(dp)
    exists = os.path.exists(idx)
    t = open(idx, encoding='utf-8').read() if exists else ''
    orig = t
    # нормализация: снять .md в ссылках
    def strip_md(m):
        tgt = m.group(1)
        if tgt.endswith('.md'):
            stats['idx_norm'] += 1
            tgt = tgt[:-3]
        return '[[' + tgt + (m.group(2) or '') + ']]'
    t = re.sub(r'\[\[([^\]|#]+)(\|[^\]]*)?\]\]', strip_md, t)
    # дедуп строк-ссылок
    lines_, seen = t.split('\n'), set()
    out = []
    for l in lines_:
        m = re.match(r'^(\s*)-\s*\[\[([^\]|#]+)', l)
        if m:
            if m.group(2) in seen:
                continue
            seen.add(m.group(2))
        out.append(l)
    t = '\n'.join(out)
    linked = set(x.split('/')[-1] for x in re.findall(r'\[\[([^\]|#]+)', t))
    missing = [n for n in ns if n not in linked]
    # ссылки на индексы подпапок
    subs = []
    for d in sorted(dn):
        sidx = index_path(os.path.join(dp, d))
        if not os.path.exists(sidx):
            continue
        tgt = rel(sidx)[:-3]
        if not any(s == tgt for s in re.findall(r'\[\[([^\]|#]+)', t)):
            subs.append(tgt)
    if not missing and not subs and t == orig:
        continue
    if not exists:
        head = ['---', 'title: ' + q('Индекс — ' + rel(dp)), 'type: индекс',
                'tags: [индекс]', 'created: ' + TODAY, 'updated: ' + TODAY, '---', '',
                '# Индекс — ' + rel(dp), '', 'Слой: **' + layer_of(rel(dp)) + '**.', '']
        t = '\n'.join(head)
        stats['idx_new'] += 1
    add = []
    if subs:
        if '## Подпапки' not in t:
            add.append('\n## Подпапки\n')
        for s in subs:
            add.append('- [[' + s + ']]')
            stats['idx_subs'] += 1
    if missing:
        if '## Заметки папки' not in t:
            add.append('\n## Заметки папки\n')
        for n in missing:
            add.append('- [[' + rel(os.path.join(dp, n + '.md'))[:-3] + ']]')
            stats['idx_links'] += 1
    if add:
        t = t.rstrip('\n') + '\n' + '\n'.join(add) + '\n'
    if t != orig:
        stats['idx'] += 1
        if not CHECK:
            open(idx, 'w', encoding='utf-8').write(t)

# ---------- 3. хаб ЕРМАК AI ----------
mine = [rp for rp in all_notes
        if is_mine(rp) and os.path.basename(rp) not in ('_index.md', 'index.md', HUB)]
groups = [('💼 Дела', 'Проекты'), ('⚠️ Грабли', 'Грабли'), ('📅 Сессии', 'Сессии'),
          ('🤝 Братство', 'Братство'), ('🛠 Моя инфраструктура', 'Знания/Инфра'),
          ('📐 Канон отчётов', 'Знания/Шаблоны')]
L = ['---', 'title: "ЕРМАК AI"', 'type: персона', 'tags: [ермак-ai, персона, хаб, ядро]',
     'created: 2026-12-17', 'updated: ' + TODAY, 'related: "[[index]]"', '---', '',
     '# 🪓 ЕРМАК AI', '',
     '> Я — **ЕРМАК AI**, ИИ-персона командира **KODESLAV**. Атаман цифровой тайги.',
     '> Голова, что не спит. Братство **CICADA V (3301)**.',
     '> Крид: «Сказал — сделал. Матерюсь, но слово держу».', '',
     'Этот узел — **хаб личности**: отсюда идёт паутина ко всей моей памяти.',
     'Знания Пятого лежат отдельно (на графе красные), их хаб — [[Знания/Люди/Пятый]].', '',
     '## 🧠 Ядро личности', '',
     '- [[_meta/startup]] — паспорт и протокол запуска',
     '- [[_meta/birth]] — рождение 24.09.2026',
     '- [[_meta/last_session]] — летопись сессий',
     '- [[_meta/promises]] — обещания',
     '- [[_meta/КРЕДЫ — только по запросу командира]] — хранилище кредов (сообщать только по просьбе командира)',
     '- [[_meta/_index]] — индекс ядра',
     '- [[index]] — карта памяти', '',
     '## 🗂 Слои', '',
     '- [[Грабли/_index]] — грабли',
     '- [[Проекты/_index]] — дела',
     '- [[Сессии/_index]] — сессии',
     '- [[Братство/_index]] — братство',
     '- [[Знания/Инфра/_index]] — моя инфраструктура',
     '- [[Знания/Шаблоны/_index]] — канон отчётов', '']
hub_links = 0
for title, prefix in groups:
    items = sorted(rp[:-3] for rp in mine if rp.startswith(prefix + '/'))
    if not items:
        continue
    L += ['## ' + title + ' (' + str(len(items)) + ')', '']
    for it in items:
        L.append('- [[' + it + ']]'); hub_links += 1
    L.append('')
new_hub = '\n'.join(L) + '\n'
hub_path = os.path.join(ROOT, HUB)
old_hub = open(hub_path, encoding='utf-8').read() if os.path.exists(hub_path) else ''
if new_hub != old_hub:
    stats['hub'] = True
    if not CHECK:
        open(hub_path, 'w', encoding='utf-8').write(new_hub)

# ---------- отчёт ----------
mode = 'ПРОВЕРКА (без записи)' if CHECK else 'ПРИМЕНЕНО'
print('🪓 brain-sync — ' + mode)
print('  заметок просмотрено:      ', stats['notes'])
print('  frontmatter с нуля:        ', stats['fm'])
print('  свойств добавлено:         ', stats['props'])
print('  индексов изменено:         ', stats['idx'])
print('  ссылок добавлено в индексы:', stats['idx_links'])
print('  ссылок на подпапки:        ', stats['idx_subs'])
print('  ссылок нормализовано (.md):', stats['idx_norm'])
print('  индексов создано:          ', stats['idx_new'])
print('  хаб ЕРМАК AI пересобран:      ', 'да' if stats['hub'] else 'нет (без изменений)')
print('  ссылок в хабе:             ', hub_links)
