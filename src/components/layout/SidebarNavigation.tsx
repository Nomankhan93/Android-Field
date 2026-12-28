import {useEffect, useMemo, useRef, useState, type ComponentType} from 'react';
import {ChevronDown, ChevronUp, KeyRound, Lock, LogOut, MonitorSmartphone, Power, type LucideIcon} from 'lucide-react';
import {readAccountActionsExpanded, saveAccountActionsExpanded, type NavigationGroup} from '../../app/navigation';

type IconType = ComponentType<{size?: number}>;

const CLOSED_BY_DEFAULT = ['More','Impact operations','System'];
const ACCOUNT_PANEL_ID = 'account-actions-panel';
export const SECURITY_PANEL_ID = 'account-security-panel';
export const PRIVACY_PANEL_ID = 'account-privacy-panel';

type Props = {
  groups: NavigationGroup[];
  items: readonly (readonly [string, IconType])[];
  page: string;
  label: (page:string)=>string;
  onNavigate: (page:string)=>void;
  unread: number;
};

export function SidebarNavigation({groups,items,page,label,onNavigate,unread}: Props) {
  const activeGroup=groups.find(group=>group.pages.includes(page))?.label;
  // Leave the active group out from the start, so it is never painted closed on first load.
  const [closed,setClosed]=useState(()=>CLOSED_BY_DEFAULT.filter(name=>name!==activeGroup));
  // `page` is a dependency so that navigating within a manually closed group reopens it.
  useEffect(()=>{
    if(activeGroup)setClosed(old=>old.includes(activeGroup)?old.filter(name=>name!==activeGroup):old);
  },[activeGroup,page]);
  const toggleGroup=(group:string)=>
    setClosed(old=>old.includes(group)?old.filter(name=>name!==group):[...old,group]);
  const icons=useMemo(()=>new Map(items),[items]);

  return <nav aria-label="Main navigation" className="workspace-navigation">
    {groups.map((group,index)=>{
      const collapsed=closed.includes(group.label);
      const panel=`sidebar-group-${index}`;
      return <section className={`nav-section${collapsed?' group-closed':''}`} key={group.label} aria-label={group.label}>
        <button type="button" className="nav-group-toggle" aria-expanded={!collapsed} aria-controls={panel}
          onClick={()=>toggleGroup(group.label)}>
          <span>{group.label}</span><ChevronDown size={13} aria-hidden="true"/>
        </button>
        <div id={panel} className="nav-group-items">
          {group.pages.map(name=>{
            const Icon=icons.get(name);
            if(!Icon)return null;
            const title=label(name);
            const count=name==='Notifications'&&unread>0?unread:0;
            const active=page===name;
            return <button type="button" key={name} className={`nav-item${active?' active':''}`} title={title}
              aria-label={count>0?`${title}, ${count} unread`:title} aria-current={active?'page':undefined}
              onClick={()=>onNavigate(name)}>
              <Icon size={19}/><span className="nav-item-label">{title}</span>
              {count>0&&<span className="nav-count" aria-hidden="true">{count>99?'99+':count}</span>}
            </button>;
          })}
        </div>
      </section>;
    })}
  </nav>;
}

type AccountActionProps = {
  label: string;
  icon: LucideIcon;
  onClick: ()=>void;
  iconSize?: number;
  variant?: string;
  expanded?: boolean;
  controls?: string;
};

function AccountAction({label,icon:Icon,onClick,iconSize=17,variant,expanded,controls}: AccountActionProps) {
  return <button type="button" className={variant?`logout ${variant}`:'logout'} onClick={onClick}
    title={label} aria-label={label} aria-expanded={expanded}
    aria-controls={expanded?controls:undefined}>
    <Icon size={iconSize} aria-hidden="true"/>
    <span>{label}</span>
  </button>;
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
 * the navigation keeps the freed height.
 *
 * Only the identity toggle saves the open/closed choice. Escape, outside
 * click and choosing an action close the menu without saving. Escape and
 * actions also return focus to the toggle; an outside click leaves focus
 * with whatever the user clicked.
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
    const onKeyDown=(event: KeyboardEvent)=>{
      if(event.key!=='Escape')return;
      event.stopPropagation();
      setOpen(false);
      toggleRef.current?.focus();
    };
    document.addEventListener('pointerdown',onPointerDown);
    document.addEventListener('keydown',onKeyDown);
    return ()=>{
      document.removeEventListener('pointerdown',onPointerDown);
      document.removeEventListener('keydown',onKeyDown);
    };
  },[open]);

  const toggle=()=>{
    const next=!open;
    setOpen(next);
    saveAccountActionsExpanded(next);
  };
  const closeAndRefocus=()=>{setOpen(false);toggleRef.current?.focus();};
  const choose=(action: ()=>void)=>()=>{closeAndRefocus();action();};

  return <div className="sidebar-footer" ref={footerRef}>
    {open&&<div className="account-actions account-menu" id={ACCOUNT_PANEL_ID} role="group" aria-label="Account">
      <AccountAction label="Security (MFA)" icon={KeyRound} expanded={securityOpen}
        controls={SECURITY_PANEL_ID} onClick={choose(onSecurity)}/>
      <AccountAction label="Privacy & consent" icon={Lock} expanded={privacyOpen}
        controls={PRIVACY_PANEL_ID} onClick={choose(onPrivacy)}/>
      <div className="account-divider" aria-hidden="true"/>
      <AccountAction label="Sign out" icon={LogOut} variant="logout-primary" onClick={choose(onSignOut)}/>
      <AccountAction label="Sign out other devices" icon={MonitorSmartphone} iconSize={15}
        variant="logout-secondary" onClick={choose(onSignOutOtherDevices)}/>
      <AccountAction label="Sign out all devices" icon={Power} iconSize={15}
        variant="logout-secondary logout-danger" onClick={choose(onSignOutAllDevices)}/>
    </div>}
    <button type="button" className="identity account-toggle" ref={toggleRef} onClick={toggle}
      aria-expanded={open} aria-controls={open?ACCOUNT_PANEL_ID:undefined}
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
