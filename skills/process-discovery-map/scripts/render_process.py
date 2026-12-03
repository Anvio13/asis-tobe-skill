#!/usr/bin/env python3
"""Render a small, editable swimlane diagram from a validated JSON process model."""
from __future__ import annotations

import argparse
import json
import math
import re
import sys
import textwrap
import xml.etree.ElementTree as ET
from collections import defaultdict, deque
from pathlib import Path

SVG = 'http://www.w3.org/2000/svg'
ET.register_namespace('', SVG)
COL_X, COL_W = 140, 220
LANE_Y, LANE_H = 110, 170
TASK_W, TASK_H = 180, 76
PALETTE = {
    'task': ('#ffffff', '#4865b8', '#172039'),
    'ai': ('#4e4bea', '#4e4bea', '#ffffff'),
    'human': ('#fff1f4', '#ce5868', '#8e3143'),
    'decision': ('#fffaf0', '#c4a34b', '#574518'),
    'start': ('#ffffff', '#42a682', '#1d6951'),
    'end': ('#ffffff', '#ce5868', '#8e3143'),
}
BADGES = {
    'document': ('#fff8df', '#d2b961', '#755b12'),
    'context': ('#f2f5ff', '#6f83d9', '#324ea6'),
    'pain': ('#fff0f1', '#dc8590', '#a33244'),
    'time': ('#eef6ff', '#8eb5dc', '#28557e'),
}
PORTS = {'left', 'right', 'top', 'bottom'}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def string(value, name, maximum):
    require(isinstance(value, str) and value.strip(), f'{name}: непустая строка обязательна')
    require(len(value) <= maximum, f'{name}: максимум {maximum} символов')
    require(not re.search(r'[\x00-\x08\x0b\x0c\x0e-\x1f]', value), f'{name}: недопустимый управляющий символ')
    return value


def validate(model):
    require(isinstance(model, dict), 'Модель должна быть JSON-объектом')
    string(model.get('title'), 'title', 120)
    if model.get('subtitle'):
        string(model['subtitle'], 'subtitle', 180)
    require(model.get('phase') in ('as-is', 'to-be'), 'phase: требуется as-is или to-be')
    lanes, nodes, edges = model.get('lanes'), model.get('nodes'), model.get('edges')
    require(isinstance(lanes, list) and 1 <= len(lanes) <= 12, 'lanes: требуется от 1 до 12 дорожек')
    require(isinstance(nodes, list) and 2 <= len(nodes) <= 100, 'nodes: требуется от 2 до 100 узлов')
    require(isinstance(edges, list) and edges, 'edges: требуется непустой массив')
    lane_index = {}
    for i, lane in enumerate(lanes):
        require(isinstance(lane, dict), f'lanes[{i}]: требуется объект')
        ident = string(lane.get('id'), f'lanes[{i}].id', 48)
        string(lane.get('label'), f'lanes[{i}].label', 40)
        require(ident not in lane_index, f'Повтор дорожки: {ident}')
        lane_index[ident] = i
    by_id, occupied = {}, set()
    for i, node in enumerate(nodes):
        require(isinstance(node, dict), f'nodes[{i}]: требуется объект')
        ident = string(node.get('id'), f'nodes[{i}].id', 48)
        require(ident not in by_id, f'Повтор узла: {ident}')
        require(node.get('type') in PALETTE, f'{ident}: неизвестный type')
        require(node.get('lane') in lane_index, f'{ident}: неизвестная lane')
        col = node.get('col')
        require(type(col) is int and 0 <= col <= 40, f'{ident}: col должен быть целым от 0 до 40')
        require((node['lane'], col) not in occupied, f'{ident}: в этой дорожке и колонке уже есть узел')
        occupied.add((node['lane'], col))
        string(node.get('label'), f'{ident}.label', 64)
        badge = node.get('badge')
        if badge is not None:
            require(isinstance(badge, dict) and badge.get('kind') in BADGES, f'{ident}: неизвестный badge')
            string(badge.get('label'), f'{ident}.badge.label', 26)
            require(node['type'] not in ('start', 'end', 'decision'), f'{ident}: badge допустим только у задачи')
        by_id[ident] = node
    forward, backward = defaultdict(list), defaultdict(list)
    for i, edge in enumerate(edges):
        require(isinstance(edge, dict), f'edges[{i}]: требуется объект')
        a, b = edge.get('from'), edge.get('to')
        require(a in by_id and b in by_id, f'edges[{i}]: ссылка на неизвестный узел')
        require(a != b, f'edges[{i}]: самоссылку замените отдельным шагом возврата')
        if edge.get('label'):
            string(edge['label'], f'edges[{i}].label', 26)
        for field in ('source_port', 'target_port'):
            require(field not in edge or edge[field] in PORTS, f'edges[{i}].{field}: неизвестный порт')
        points = edge.get('via', [])
        require(isinstance(points, list), f'edges[{i}].via: требуется массив координат')
        for point in points:
            require(isinstance(point, list) and len(point) == 2 and all(type(v) in (int, float) and math.isfinite(v) and v >= 0 for v in point), f'edges[{i}].via: требуется [x,y] с неотрицательными числами')
        forward[a].append(b)
        backward[b].append(a)
    starts = [n['id'] for n in nodes if n['type'] == 'start']
    ends = [n['id'] for n in nodes if n['type'] == 'end']
    require(starts and ends, 'Нужны хотя бы одно начало и один конец')
    for node in nodes:
        ident, kind = node['id'], node['type']
        if kind == 'start':
            require(not backward[ident], f'{ident}: у начала не должно быть входящих потоков')
        if kind == 'end':
            require(not forward[ident], f'{ident}: у конца не должно быть исходящих потоков')
        else:
            require(forward[ident], f'{ident}: нет исходящего потока')
        if kind == 'decision':
            outgoing = [e for e in edges if e['from'] == ident]
            require(len(outgoing) >= 2 and all(e.get('label') for e in outgoing), f'{ident}: развилке нужны хотя бы два подписанных исхода')
    def walk(initial, graph):
        seen, pending = set(initial), deque(initial)
        while pending:
            for nxt in graph[pending.popleft()]:
                if nxt not in seen:
                    seen.add(nxt)
                    pending.append(nxt)
        return seen
    reached, can_finish = walk(starts, forward), walk(ends, backward)
    require(set(by_id) <= reached, 'Недостижимые из начала узлы: ' + ', '.join(sorted(set(by_id) - reached)))
    require(set(by_id) <= can_finish, 'Нет пути к концу из узлов: ' + ', '.join(sorted(set(by_id) - can_finish)))
    return lane_index, by_id


def center(node, lane_index):
    return COL_X + COL_W * node['col'] + TASK_W / 2, LANE_Y + LANE_H * lane_index[node['lane']] + 70


def dimensions(node):
    if node['type'] in ('start', 'end'):
        return 42, 42
    if node['type'] == 'decision':
        return 62, 62
    return TASK_W, TASK_H


def anchor(node, lane_index, port):
    x, y = center(node, lane_index)
    w, h = dimensions(node)
    return {'left': (x-w/2, y), 'right': (x+w/2, y), 'top': (x, y-h/2), 'bottom': (x, y+h/2)}[port]


def edge_route(edge, by_id, lane_index):
    src, dst = by_id[edge['from']], by_id[edge['to']]
    sx, sy = center(src, lane_index)
    tx, ty = center(dst, lane_index)
    if sx == tx:
        sp, tp = ('bottom', 'top') if ty > sy else ('top', 'bottom')
    elif sx < tx:
        sp, tp = 'right', 'left'
    else:
        sp, tp = 'bottom', 'bottom'
    sp, tp = edge.get('source_port', sp), edge.get('target_port', tp)
    a, b = anchor(src, lane_index, sp), anchor(dst, lane_index, tp)
    if edge.get('via'):
        points = [a] + [tuple(x) for x in edge['via']] + [b]
    elif sx > tx:
        y = max(a[1], b[1]) + 42
        points = [a, (a[0], y), (b[0], y), b]
    elif sp in ('top', 'bottom') and tp in ('top', 'bottom'):
        mid = (a[1] + b[1]) / 2
        points = [a, (a[0], mid), (b[0], mid), b]
    else:
        mid = (a[0] + b[0]) / 2
        points = [a, (mid, a[1]), (mid, b[1]), b]
    clean = []
    for point in points:
        if not clean or point != clean[-1]:
            clean.append(point)
    return clean, sp, tp


def midpoint(points):
    lengths = [math.dist(a, b) for a, b in zip(points, points[1:])]
    remaining = sum(lengths) / 2
    for a, b, length in zip(points, points[1:], lengths):
        if length >= remaining and length:
            ratio = remaining / length
            return a[0] + (b[0]-a[0])*ratio, a[1] + (b[1]-a[1])*ratio
        remaining -= length
    return points[-1]


def wrapped(label, width):
    lines = []
    for paragraph in label.splitlines() or ['']:
        lines.extend(textwrap.wrap(paragraph, width=width, break_long_words=True, break_on_hyphens=False) or [''])
    return lines


def svg_tag(parent, tag, **attrs):
    return ET.SubElement(parent, f'{{{SVG}}}{tag}', {k.replace('_', '-'): str(v) for k, v in attrs.items()})


def svg_text(parent, x, y, label, size=16, fill='#172039', weight='normal', anchor='middle', width=20, lineheight=18):
    lines = wrapped(label, width)
    text = svg_tag(parent, 'text', x=x, y=y-(len(lines)-1)*lineheight/2, text_anchor=anchor, font_family='Arial, Helvetica, sans-serif', font_size=size, font_weight=weight, fill=fill)
    for i, line in enumerate(lines):
        child = svg_tag(text, 'tspan', x=x, dy=0 if i == 0 else lineheight)
        child.text = line
    return text


def render_svg(model, lane_index, by_id, width, height):
    root = ET.Element(f'{{{SVG}}}svg', {'width':str(width),'height':str(height),'viewBox':f'0 0 {width} {height}','style':'width:100%;height:auto;','role':'img','aria-label':model['title']})
    defs = svg_tag(root, 'defs')
    marker = svg_tag(defs, 'marker', id='arrow', markerWidth=10, markerHeight=10, refX=9, refY=3.5, orient='auto', markerUnits='strokeWidth')
    svg_tag(marker, 'path', d='M0,0 L0,7 L9,3.5 z', fill='#6683d0')
    grad = svg_tag(defs, 'linearGradient', id='wash', x1='0%', y1='0%', x2='100%', y2='100%')
    svg_tag(grad, 'stop', offset='0%', stop_color='#f7f4ff')
    svg_tag(grad, 'stop', offset='52%', stop_color='#f1f8ff')
    svg_tag(grad, 'stop', offset='100%', stop_color='#f8f3ff')
    svg_tag(root, 'rect', x=0, y=0, width=width, height=height, fill='#ffffff')
    svg_text(root, 44, 43, model['title'], size=26, weight='bold', anchor='start', width=100)
    if model.get('subtitle'):
        svg_text(root, 44, 75, model['subtitle'], size=14, fill='#65728c', anchor='start', width=160)
    for i, lane in enumerate(model['lanes']):
        y = LANE_Y + i * LANE_H
        svg_tag(root, 'rect', x=32, y=y, width=width-64, height=LANE_H, fill='url(#wash)', stroke='#d8dff0')
        svg_tag(root, 'rect', x=32, y=y, width=70, height=LANE_H, fill='#e9edfb', stroke='#d8dff0')
        svg_text(root, 67, y+LANE_H/2+5, lane['label'], size=13, fill='#37559d', weight='bold', width=18).set('transform', f'rotate(-90 67 {y+LANE_H/2+5})')
    for edge in model['edges']:
        points, _, _ = edge_route(edge, by_id, lane_index)
        svg_tag(root, 'polyline', points=' '.join(f'{x:g},{y:g}' for x,y in points), fill='none', stroke='#6683d0', stroke_width=2.5, stroke_linejoin='round', marker_end='url(#arrow)')
        if edge.get('label'):
            x, y = midpoint(points)
            label_width = max(31, min(190, len(edge['label'])*8+16))
            svg_tag(root, 'rect', x=x-label_width/2, y=y-22, width=label_width, height=21, rx=10, fill='#ffffff', stroke='#dce3f2')
            svg_text(root, x, y-7, edge['label'], size=12, fill='#3857aa', weight='bold', width=26)
    for node in model['nodes']:
        x,y = center(node, lane_index)
        kind = node['type']
        fill, stroke, color = PALETTE[kind]
        if kind in ('start','end'):
            svg_tag(root, 'circle', cx=x, cy=y, r=21, fill=fill, stroke=stroke, stroke_width=3 if kind=='start' else 5)
            svg_text(root, x, y+47, node['label'], size=13, fill=color, width=19, lineheight=15)
        elif kind == 'decision':
            svg_tag(root, 'polygon', points=f'{x:g},{y-31:g} {x+31:g},{y:g} {x:g},{y+31:g} {x-31:g},{y:g}', fill=fill, stroke=stroke, stroke_width=2)
            svg_text(root, x, y+6, '×', size=19, fill=color, weight='bold', width=5)
            svg_text(root, x, y-44, node['label'], size=12, fill=color, weight='bold', width=24, lineheight=13)
        else:
            svg_tag(root, 'rect', x=x-TASK_W/2, y=y-TASK_H/2, width=TASK_W, height=TASK_H, rx=12, fill=fill, stroke=stroke, stroke_width=1.8)
            svg_text(root, x, y+5, node['label'], size=15, fill=color, weight='bold', width=21, lineheight=17)
        badge = node.get('badge')
        if badge:
            bf,bs,bc = BADGES[badge['kind']]
            bw = min(174,max(58,len(badge['label'])*7+20))
            svg_tag(root, 'rect', x=x-bw/2, y=y+48, width=bw, height=23, rx=10, fill=bf, stroke=bs, stroke_dasharray='4 3' if badge['kind']=='context' else '')
            svg_text(root, x, y+64, badge['label'], size=11, fill=bc, width=26)
    legend_y = LANE_Y + len(model['lanes'])*LANE_H + 42
    svg_text(root, 42, legend_y, '○ начало     ◯ конец     ▭ задача     ■ ИИ     ▭ решение человека     ◇ развилка     · документ / контекст / проблема', size=13, fill='#55627b', anchor='start', width=150)
    return ET.tostring(root, encoding='unicode', xml_declaration=True)


def mx_cell(root, ident, value, style, x, y, w, h):
    cell = ET.SubElement(root, 'mxCell', {'id':ident,'value':value,'style':style,'vertex':'1','parent':'1'})
    ET.SubElement(cell, 'mxGeometry', {'x':str(x),'y':str(y),'width':str(w),'height':str(h),'as':'geometry'})
    return cell


def render_drawio(model, lane_index, by_id, width, height):
    top = ET.Element('mxfile', {'host':'app.diagrams.net','type':'device'})
    diagram = ET.SubElement(top, 'diagram', {'id':'process','name':model['phase']})
    graph = ET.SubElement(diagram, 'mxGraphModel', {'dx':'0','dy':'0','grid':'1','gridSize':'10','guides':'1','tooltips':'1','connect':'1','arrows':'1','page':'1','pageWidth':str(width),'pageHeight':str(height),'background':'#ffffff'})
    root = ET.SubElement(graph, 'root')
    ET.SubElement(root, 'mxCell', {'id':'0'})
    ET.SubElement(root, 'mxCell', {'id':'1','parent':'0'})
    mx_cell(root,'title',model['title'],'text;html=0;whiteSpace=wrap;align=left;verticalAlign=middle;fontSize=26;fontStyle=1;fontColor=#172039;',44,20,width-88,40)
    mx_cell(root,'subtitle',model.get('subtitle',''),'text;html=0;whiteSpace=wrap;align=left;verticalAlign=middle;fontSize=14;fontColor=#65728c;',44,62,width-88,25)
    for i,lane in enumerate(model['lanes']):
        y = LANE_Y+i*LANE_H
        mx_cell(root,f'lane-{i}','','rounded=0;fillColor=#f5f7ff;strokeColor=#d8dff0;movable=0;',32,y,width-64,LANE_H)
        mx_cell(root,f'lane-label-{i}',lane['label'],'rounded=0;fillColor=#e9edfb;strokeColor=#d8dff0;horizontal=0;fontColor=#37559d;fontSize=13;fontStyle=1;whiteSpace=wrap;html=0;',32,y,70,LANE_H)
    portxy = {'left':(0,0.5),'right':(1,0.5),'top':(0.5,0),'bottom':(0.5,1)}
    for i,edge in enumerate(model['edges']):
        points, sp, tp = edge_route(edge, by_id, lane_index)
        ex,ey=portxy[sp]; ix,iy=portxy[tp]
        style=f'edgeStyle=orthogonalEdgeStyle;rounded=0;orthogonalLoop=1;jettySize=auto;html=0;strokeColor=#6683d0;strokeWidth=2;endArrow=block;endFill=1;fontColor=#3857aa;fontSize=12;labelBackgroundColor=#ffffff;exitX={ex};exitY={ey};exitPerimeter=1;entryX={ix};entryY={iy};entryPerimeter=1;'
        cell=ET.SubElement(root,'mxCell',{'id':f'edge-{i}','value':edge.get('label',''),'style':style,'edge':'1','parent':'1','source':'node-'+edge['from'],'target':'node-'+edge['to']})
        geo=ET.SubElement(cell,'mxGeometry',{'relative':'1','as':'geometry'})
        if len(points)>2:
            arr=ET.SubElement(geo,'Array',{'as':'points'})
            for x,y in points[1:-1]:
                ET.SubElement(arr,'mxPoint',{'x':f'{x:g}','y':f'{y:g}'})
    for node in model['nodes']:
        x,y = center(node,lane_index)
        w,h = dimensions(node)
        kind=node['type']; fill,stroke,color=PALETTE[kind]
        shape={'start':'ellipse','end':'ellipse','decision':'rhombus'}.get(kind,'rounded=1;arcSize=15')
        style=f'{shape};whiteSpace=wrap;html=0;fillColor={fill};strokeColor={stroke};strokeWidth={3 if kind=="end" else 2};fontColor={color};fontSize={11 if kind=="decision" else 15};fontStyle=1;'
        value = '' if kind in ('start','end') else ('×' if kind == 'decision' else node['label'])
        mx_cell(root,'node-'+node['id'],value,style,x-w/2,y-h/2,w,h)
        if kind in ('start','end'):
            mx_cell(root,'label-'+node['id'],node['label'],f'text;html=0;whiteSpace=wrap;align=center;fontSize=13;fontColor={color};',x-90,y+27,180,40)
        elif kind == 'decision':
            mx_cell(root,'label-'+node['id'],node['label'],f'text;html=0;whiteSpace=wrap;align=center;fontSize=12;fontStyle=1;fontColor={color};',x-90,y-61,180,24)
        badge=node.get('badge')
        if badge:
            bf,bs,bc=BADGES[badge['kind']]
            bw=min(174,max(58,len(badge['label'])*7+20))
            style=f'rounded=1;arcSize=50;whiteSpace=wrap;html=0;fillColor={bf};strokeColor={bs};fontColor={bc};fontSize=11;'+('dashed=1;' if badge['kind']=='context' else '')
            mx_cell(root,'badge-'+node['id'],badge['label'],style,x-bw/2,y+48,bw,23)
    legend='○ начало     ◯ конец     ▭ задача     ■ ИИ     ▭ решение человека     ◇ развилка     · документ / контекст / проблема'
    mx_cell(root,'legend',legend,'text;html=0;whiteSpace=wrap;align=left;fontSize=13;fontColor=#55627b;',42,LANE_Y+len(model['lanes'])*LANE_H+22,width-84,40)
    return ET.tostring(top,encoding='unicode',xml_declaration=True)


def main():
    parser=argparse.ArgumentParser(description='Создать SVG и редактируемый draw.io из модели процесса')
    parser.add_argument('model',type=Path)
    parser.add_argument('--out',type=Path,required=True,help='папка выходных файлов')
    args=parser.parse_args()
    try:
        model=json.loads(args.model.read_text(encoding='utf-8'))
        lane_index,by_id=validate(model)
        width=COL_X+(max(n['col'] for n in model['nodes'])+1)*COL_W+40
        height=LANE_Y+len(model['lanes'])*LANE_H+100
        for edge in model['edges']:
            for x,y in edge.get('via',[]):
                width=max(width,math.ceil(x+40)); height=max(height,math.ceil(y+40))
        args.out.mkdir(parents=True,exist_ok=True)
        svg=args.out/(args.model.stem+'.svg')
        drawio=args.out/(args.model.stem+'.drawio')
        svg.write_text(render_svg(model,lane_index,by_id,width,height)+'\n',encoding='utf-8')
        drawio.write_text(render_drawio(model,lane_index,by_id,width,height)+'\n',encoding='utf-8')
        print(f'SVG: {svg}\nDRAWIO: {drawio}')
    except (OSError,ValueError,TypeError,json.JSONDecodeError) as error:
        print(f'Ошибка: {error}',file=sys.stderr)
        return 1
    return 0

if __name__ == '__main__':
    raise SystemExit(main())
