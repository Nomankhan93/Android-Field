import {useEffect, useRef, useState, type ComponentType} from 'react';
import {ChevronDown, ChevronUp, KeyRound, Lock, LogOut, MonitorSmartphone, Power} from 'lucide-react';
import {readAccountActionsExpanded, saveAccountActionsExpanded, type NavigationGroup} from '../../app/navigation';

type Props = {
  groups: NavigationGroup[];
  items: readonly (readonly [string, ComponentType<{size?: number}>])[];
  page: string;
  label: (page:string)=>string;
  onNavigate: (page:string)=>void;
  unread: number;
};
export function SidebarNavigation({groups,items,page,label,onNavigate,unread}: Props) {
  const [closed,setClosed]=useState<string[]>(['More','Impact operations','System']);
  const activeGroup=groups.find(group=>group.pages.includes(page))?.label;
  useEffect(()=>{if(activeGroup)setClosed(old=>old.filter(name=>name!==activeGroup));},[activeGroup,page]);
  return <nav aria-label="Main navigation" className="workspace-navigation">
    {groups.map((group,index)=>{
      const collapsed=closed.includes(group.label);
      const panel=`sidebar-group-${index}`;
      return <section className={`nav-section${collapsed?' group-closed':''}`} key={group.label} aria-label={group.label}>
        <button type="button" className="nav-group-toggle" aria-expanded={!collapsed} aria-controls={panel}
          onClick={()=>setClosed(old=>collapsed?old.filter(name=>name!==group.label):[...old,group.label])}>
          <span>{group.label}</span><ChevronDown size={13}/>
        </button>
        <div id={panel} className="nav-group-items">
          {group.pages.map(name=>{
            const Icon=items.find(([id])=>id===name)?.[1];
            if(!Icon)return null;
            const title=label(name);
            const count=name==='Notifications'?unread:0;
            return <button type="button" key={name} className={`nav-item${page===name?' active':''}`} title={title}
              aria-label={count?`${title}, ${count} unread`:title} aria-current={page===name?'page':undefined} onClick={()=>onNavigate(name)}>
              <Icon size={19}/><span className="nav-item-label">{title}</span>
              {count>0&&<span className="nav-count" aria-hidden="true">{count>99?'99+':count}</span>}
            </button>;
          })}
        </div>
      </section>;
    })}
  </nav>;
}

type AccountActionsProps = {
  name: string;
  detail: string;
  initial: string;
  securityOpen: boolean;
  privacyOpen: boolean;
  onSecurity: ()=>void;
  onPrivacy: ()=>void;
  onSignOut: ()=>void;
  onSignOutOtherDevices: ()=>void;
  onSignOutAllDevices: ()=>void;
};

/**
 * Collapsible account area pinned to the sidebar footer. By default only
 * the identity row shows; the account actions open as a popover above it
 * (beside it in the collapsed icon rail, where labels stay visible), so
 * the navigation keeps the freed height. Explicit toggle choices persist;
 * Escape, outside click and choosing an action close it transiently and
 * return focus to the identity toggle.
 */
export function AccountActionsMenu({name,detail,initial,securityOpen,privacyOpen,onSecurity,onPrivacy,onSignOut,onSignOutOtherDevices,onSignOutAllDevices}: AccountActionsProps) {
  const [open,setOpen]=useState(readAccountActionsExpanded);
  const footerRef=useRef<HTMLDivElement>(null);
  const toggleRef=useRef<HTMLButtonElement>(null);
  useEffect(()=>{
    if(!open||typeof document==='undefined')return;
    const onPointerDown=(event: PointerEvent)=>{
      if(footerRef.current&&!footerRef.current.contains(event.target as Node))setOpen(false);
    };
    document.addEventListener('pointerdown',onPointerDown);
    return ()=>document.removeEventListener('pointerdown',onPointerDown);
  },[open]);
  const toggle=()=>setOpen(old=>{saveAccountActionsExpanded(!old);return !old;});
  const closeAndRefocus=()=>{setOpen(false);toggleRef.current?.focus();};
  const choose=(action: ()=>void)=>()=>{closeAndRefocus();action();};
  return <div className="sidebar-footer" ref={footerRef}
    onKeyDown={event=>{if(event.key==='Escape'&&open){event.stopPropagation();closeAndRefocus();}}}>
    {open&&<div className="account-actions account-menu" id="account-actions-panel" role="group" aria-label="Account">
      <button type="button" className="logout" onClick={choose(onSecurity)} title="Security (MFA)" aria-label="Security (MFA)" aria-expanded={securityOpen}>
        <KeyRound size={17} />
        <span>Security (MFA)</span>
      </button>
      <button type="button" className="logout" onClick={choose(onPrivacy)} title="Privacy & consent" aria-label="Privacy & consent" aria-expanded={privacyOpen}>
        <Lock size={17} />
        <span>Privacy &amp; consent</span>
      </button>
      <div className="account-divider" aria-hidden="true" />
      <button type="button" className="logout logout-primary" onClick={choose(onSignOut)} title="Sign out" aria-label="Sign out">
        <LogOut size={17} />
        <span>Sign out</span>
      </button>
      <button type="button" className="logout logout-secondary" onClick={choose(onSignOutOtherDevices)} title="Sign out other devices" aria-label="Sign out other devices">
        <MonitorSmartphone size={15} />
        <span>Sign out other devices</span>
      </button>
      <button type="button" className="logout logout-secondary logout-danger" onClick={choose(onSignOutAllDevices)} title="Sign out all devices" aria-label="Sign out all devices">
        <Power size={15} />
        <span>Sign out all devices</span>
      </button>
    </div>}
    <button type="button" className="identity account-toggle" ref={toggleRef} onClick={toggle}
      aria-expanded={open} aria-controls="account-actions-panel"
      aria-label={`Account actions for ${name}, ${detail}`}
      title={`${name} — ${detail}`}>
      <span className="avatar" aria-hidden="true">{initial}</span>
      <span className="identity-text">
        <strong>{name}</strong>
        <small>{detail}</small>
      </span>
      <span className="account-chevron" aria-hidden="true">{open?<ChevronDown size={16}/>:<ChevronUp size={16}/>}</span>
    </button>
  </div>;
}
