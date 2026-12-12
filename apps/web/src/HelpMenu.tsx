import { useState } from 'react';
import { BookOpen, CircleHelp, Search } from 'lucide-react';
import { Link } from 'react-router-dom';

const helpTopics = [
  {
    title: 'Assessment',
    text: 'A folder that keeps one piece of security work, its permission, notes, and review together.',
    to: '/engagements',
    action: 'View assessments',
  },
  {
    title: 'Permission and scope',
    text: 'Permission is written approval to review a system. Scope is the exact list of systems that approval covers. Only include systems you own or are clearly allowed to review.',
    to: '/engagements',
    action: 'Set up permission',
  },
  {
    title: 'Asset',
    text: 'An asset is a device, website, or other system recorded in an assessment. Adding one only stores a record; it does not contact or scan it.',
    to: '/engagements',
    action: 'View assessments',
  },
  {
    title: 'Evidence',
    text: 'Evidence is the source information behind a note, such as a log excerpt or your own observation. ARES records where it came from and checks whether the saved content changes.',
    to: '/engagements',
    action: 'Save a note',
  },
  {
    title: 'Finding',
    text: 'A finding is a concern that may need attention. It starts unconfirmed and should be linked to evidence. Another person must review it before ARES marks it confirmed.',
    to: '/engagements',
    action: 'Review findings',
  },
  {
    title: 'Approval',
    text: 'An approval is a second-person check. The person who requests authorization cannot approve that same request.',
    to: '/approvals',
    action: 'View review requests',
  },
  {
    title: 'AI review',
    text: 'ARES can offer a limited, advisory review of saved notes. It may make mistakes, cannot prove a finding, and does not take actions on systems.',
    to: '/agents',
    action: 'Check AI status',
  },
  {
    title: 'Network alert',
    text: 'An alert is a signal that may need investigation, not proof of an incident. Optional network monitoring must be configured by an administrator.',
    to: '/network',
    action: 'View network alerts',
  },
];

export function HelpMenu() {
  const [search, setSearch] = useState('');
  const normalizedSearch = search.trim().toLocaleLowerCase();
  const results = helpTopics.filter(topic =>
    `${topic.title} ${topic.text}`.toLocaleLowerCase().includes(normalizedSearch),
  );

  return <details
    className="help-menu"
    onKeyDown={event => {
      if (event.key === 'Escape') {
        event.currentTarget.open = false;
        event.currentTarget.querySelector('summary')?.focus();
      }
    }}
  >
    <summary aria-label="Open help and plain-language definitions"><CircleHelp size={15}/><span>Help</span></summary>
    <section className="help-popover" aria-label="Help and plain-language definitions">
      <div className="help-popover-heading">
        <div><div className="eyebrow">ARES HELP</div><h2>Plain-language guide</h2></div>
        <BookOpen size={17} aria-hidden="true"/>
      </div>
      <label className="help-search">
        <Search size={14} aria-hidden="true"/>
        <span className="sr-only">Search help topics</span>
        <input type="search" value={search} onChange={event => setSearch(event.target.value)} placeholder="Search a word or topic"/>
      </label>
      <div className="help-topic-list">
        {results.map(topic => <article className="help-topic" key={topic.title}>
          <h3>{topic.title}</h3>
          <p>{topic.text}</p>
          <Link to={topic.to} onClick={event => {
            event.currentTarget.closest('details')?.removeAttribute('open');
          }}>{topic.action}</Link>
        </article>)}
        {!results.length && <p className="help-empty">No matching topics. Try another word.</p>}
      </div>
      <Link className="help-practice-link" to="/practice" onClick={event => {
        event.currentTarget.closest('details')?.removeAttribute('open');
      }}>Try a fictional practice situation <BookOpen size={13}/></Link>
    </section>
  </details>;
}
