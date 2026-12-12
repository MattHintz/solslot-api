"""Build an operator-reviewable catalog from specific listing JSON files, on stdout."""
import json,sys
from datetime import datetime
from pathlib import Path

def project(p):
    entries=[]
    for e in p.get('milestones',[]):
        row={**e}
        if not row.get('id'):raise ValueError('Milestones need stable ids for the Desk')
        if row['date']!='Next' and not row['date'][:4].isdigit():
            row['date']=datetime.strptime(row['date'],'%b %d, %Y').date().isoformat()
        entries.append(row)
    return dict(id=p['progressCollectionId'],name=p['name'],entries=entries)

if __name__=='__main__':print(json.dumps([project(json.loads(Path(arg).read_text())) for arg in sys.argv[1:]],indent=2))
