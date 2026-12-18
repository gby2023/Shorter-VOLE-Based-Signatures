"""Render Markdown tables."""
import re


def markdown_table(headers, rows, alignments=None, groups=None, separate_groups=False):
    headers = list(headers)
    rows = [list(row) for row in rows]
    alignments = alignments or ['left'] * len(headers)
    if len(alignments) != len(headers):
        raise ValueError('table alignment count mismatch')
    if groups:
        covered = set()
        for start, stop, label in groups:
            if not 0 <= start < stop <= len(headers) or covered.intersection(range(start, stop)):
                raise ValueError('invalid grouped table header')
            covered.update(range(start, stop))
            match = re.fullmatch(r'(.*?) \((.*?)\)', label)
            for column in range(start, stop):
                headers[column] = (match.group(1) + ' ' + headers[column] +
                                   ' (' + match.group(2) + ')') if match else label + ' ' + headers[column]

    def cell(value, bold=False, nowrap=False):
        text = ' '.join(str(value).split())
        bold = bold or (text.startswith('**') and text.endswith('**'))
        text = text.replace('**', '')
        text = re.sub(r' (?=\([+-][\d.]+%\))', '', text)
        text = re.sub(r'\(-(?=\d)', '(−', text)
        text = text.replace('|', r'\|')
        if nowrap:
            text = text.replace(' ', '\u00a0').replace('-', '\u2011').replace('/', '/\u2060')
        if not text:
            return ''
        return '**' + text + '**' if bold else text

    markers = {'left': ':---', 'right': '---:', 'center': ':---:'}
    lines = ['| ' + ' | '.join(cell(value) for value in headers) + ' |',
             '| ' + ' | '.join(markers[value] for value in alignments) + ' |']
    for row in rows:
        if len(row) != len(headers):
            raise ValueError('table column count mismatch')
        lines.append('| ' + ' | '.join(cell(value, separate_groups and column == 0 and bool(value),
                                          headers[column] == 'Scheme')
                                       for column, value in enumerate(row)) + ' |')
    return '\n'.join(lines) + '\n'
