"""Build an operator-reviewable catalog from specific listing JSON files, on stdout."""
import json
from datetime import datetime
from pathlib import Path

def project(p, *, editable=False):
    entries=[]
    for e in p.get('milestones',[]):
        row={**e}
        if not row.get('id'):raise ValueError('Milestones need stable ids for the Desk')
        if row['date']!='Next' and not row['date'][:4].isdigit():
            row['date']=datetime.strptime(row['date'],'%b %d, %Y').date().isoformat()
        entries.append(row)
    item=dict(id=p['progressCollectionId'],name=p['name'],entries=entries)
    if editable:
        item['details']=dict(status=p['status'],summary=p['summary'],
            facts=[dict(label=f['label'],value=f['value']) for f in p.get('facts',[])],
            scope=[dict(title=s['title'],detail=s['detail']) for s in p.get('scope',[])])
    return item

if __name__=='__main__':
    import argparse
    parser=argparse.ArgumentParser()
    parser.add_argument('--editable',action='store_true',help='Enable Desk edits to listing text only')
    parser.add_argument('files',nargs='+',type=Path)
    args=parser.parse_args()
    print(json.dumps([project(json.loads(f.read_text()),editable=args.editable) for f in args.files],indent=2))
