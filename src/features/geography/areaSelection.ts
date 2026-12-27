import type {Geo} from './model';
export const areaKinds=['country','province','division','district','taluka','uc','village','ward'];
// Whole-country, whole-province and whole-division operating areas are
// stored as that geography id itself (owner decisions 2026-12-27), so
// every geography kind is an operating kind. The country node (Pakistan,
// seeded by migration 20261013000810) is a standalone root, not the parent
// of provinces: reparenting provinces would change every geography path,
// caption and province-root assumption in the app. Coverage is therefore
// ancestry-based plus one explicit rule: a country area covers every
// target in the hierarchy (operatingAreaCovers).
export const operatingKinds=['country','province','division','district','taluka','uc','village','ward'];
export const areaLabels:Record<string,string>={country:'Country',province:'Province / Territory',division:'Division',district:'District',taluka:'Taluka / Tehsil',uc:'Union Council',village:'Village',ward:'Ward'};
export function areaPath(id:string|null,rows:Geo[]):Geo[]{
 const path:Geo[]=[],seen=new Set<string>();let key=id;
 while(key){const node=rows.find(g=>g.id===key);if(!node||seen.has(key))return [];seen.add(key);path.unshift(node);key=node.parent_id}
 return path;
}
export function selectableArea(id:string|null,rows:Geo[]){
 const path=areaPath(id,rows);
 return path.length>0&&(path[0].kind==='province'||path[0].kind==='country')&&path.every((g,i)=>g.active&&areaKinds.includes(g.kind)&&(i===0||areaKinds.indexOf(g.kind)>areaKinds.indexOf(path[i-1].kind)));
}
export function areaOptions(parent:string|null,rows:Geo[]){return rows.filter(g=>g.parent_id===parent&&selectableArea(g.id,rows)).sort((a,b)=>a.name.localeCompare(b.name,'en',{sensitivity:'base',numeric:true})||a.id.localeCompare(b.id))}
export function areaCaption(id:string,rows:Geo[]){return areaPath(id,rows).map(g=>g.name).join(' / ')||`Saved area (${id})`}
// Clear whole-area wording for the broad levels: stopping at Province or
// Division is a complete operating-area choice, not a navigation step.
export function operatingAreaLabel(id:string,rows:Geo[]){
 const node=rows.find(g=>g.id===id);
 if(!node)return areaCaption(id,rows);
 if(node.kind==='country')return `Whole ${node.name} (all provinces)`;
 if(node.kind==='province')return `Whole ${node.name} (all divisions/districts)`;
 if(node.kind==='division')return `Whole ${node.name} (all districts)`;
 return `Whole ${node.name}`;
}
export function operatingAreaCaption(id:string,rows:Geo[]){
 const node=rows.find(g=>g.id===id);
 if(node&&(node.kind==='country'||node.kind==='province'||node.kind==='division'))return operatingAreaLabel(id,rows);
 return areaCaption(id,rows);
}
// Ancestry-aware coverage: a selected area covers a target when the
// selected id is the target itself or one of its ancestors, so a
// whole-Sindh organization covers any Sindh district/taluka target and a
// whole-division organization covers any district inside that division.
function isCountry(id:string,rows:Geo[]){return rows.find(g=>g.id===id)?.kind==='country'}
export function operatingAreaCovers(selected:string[],targetId:string|null,rows:Geo[]){
 if(!targetId)return false;
 if(selected.includes(targetId))return true;
 const path=areaPath(targetId,rows);
 if(!path.length)return false;
 // Whole country covers every target in the hierarchy; any other stored
 // area covers itself and its descendants.
 if(selected.some(id=>isCountry(id,rows)))return true;
 return path.some(g=>selected.includes(g.id));
}
function coveringArea(selected:string[],id:string,rows:Geo[]){
 // The already-selected broader area (or the area itself) covering id.
 if(!isCountry(id,rows)){const country=selected.find(other=>isCountry(other,rows));if(country)return country}
 const path=areaPath(id,rows);
 return path.find(g=>selected.includes(g.id))?.id||null;
}
function coveredDescendants(selected:string[],id:string,rows:Geo[]){
 // Already-selected narrower areas that adding id would make redundant.
 if(isCountry(id,rows))return selected.filter(other=>other!==id&&areaPath(other,rows).length>0);
 return selected.filter(other=>other!==id&&areaPath(other,rows).some(g=>g.id===id));
}
export function addOperatingArea(selected:string[],id:string|null,rows:Geo[]){
 if(!id||selected.includes(id)||selected.length>=100||!selectableArea(id,rows)||!operatingKinds.includes(rows.find(g=>g.id===id)?.kind||''))return selected;
 // Already covered by a broader selected area: adding it changes nothing.
 if(coveringArea(selected,id,rows))return selected;
 // Adding a broader area replaces narrower areas it already covers, so
 // Whole Pakistan / Whole Sindh + Umerkot can never both be stored here.
 const redundant=new Set(coveredDescendants(selected,id,rows));
 return [...selected.filter(other=>!redundant.has(other)),id];
}

export type OperatingAreaCandidateStatus='none'|'covered'|'duplicate'|'limit'|'unavailable'|'addable';
export function operatingAreaCandidate(selected:string[],id:string|null,rows:Geo[]):{status:OperatingAreaCandidateStatus;reason:string}{
 if(!id)return {status:'none',reason:'Choose a whole country, province, division, district or narrower area first.'};
 if(selected.includes(id))return {status:'duplicate',reason:'This area is already added.'};
 if(selected.length>=100)return {status:'limit',reason:'Maximum 100 operating areas can be added.'};
 if(!selectableArea(id,rows))return {status:'unavailable',reason:'This area is unavailable for a new selection.'};
 const covering=coveringArea(selected,id,rows);
 if(covering)return {status:'covered',reason:`Already covered by ${operatingAreaCaption(covering,rows)} — remove that area first if you want a narrower selection.`};
 const redundant=coveredDescendants(selected,id,rows);
 if(redundant.length)return {status:'addable',reason:`Adding ${operatingAreaCaption(id,rows)} will replace ${redundant.length} narrower area${redundant.length===1?'':'s'} already covered by it.`};
 return {status:'addable',reason:''};
}
export function addOperatingAreaLabel(selected:string[]){return selected.length?'+ Add another area':'+ Add this area'}
// Until the owner applies migration 20261013000810 on the hosted database,
// the hosted save RPCs still reject province/division areas with the old
// district-or-narrower message. Translate that specific rejection into a
// clear activation notice instead of silently dropping the selection; any
// other error passes through unchanged.
export function wholeAreaSaveError(message:string,areas:string[],rows:Geo[]){
 const hasWholeArea=areas.some(id=>{const kind=rows.find(g=>g.id===id)?.kind;return kind==='country'||kind==='province'||kind==='division'});
 if(hasWholeArea&&/choose active district/i.test(message))return 'Whole country/province/division operating areas are not active on the server yet. Your selection was not saved — it will work after the pending database update (migration 20261013000810) is applied. You can remove the whole country/province/division area and choose districts meanwhile.';
 return message;
}
