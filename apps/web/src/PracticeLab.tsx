import { useState } from 'react';
import { ArrowRight, Check, CircleAlert, RotateCcw, ShieldCheck, Sparkles } from 'lucide-react';
import { Link } from 'react-router-dom';

const scenarios = [
  {
    title: 'A sign-in that looks unusual',
    story: 'You help look after accounts at a small community group. A sign-in alert appears for a team member’s account. The person says they were not using their account at that time.',
    hint: 'Separate what the record shows from what it cannot prove. Keep the record and ask neutral questions.',
    clues: [
      { title: 'The message', detail: 'At 9:14 AM, the account owner receives an alert: “New sign-in to your account.” They say they were asleep at that time.' },
      { title: 'The sign-in record', detail: 'The sign-in came from a new device and a city the employee does not recognize. The record is a clue, not proof of who used the device.' },
      { title: 'The second check', detail: 'A second sign-in check was approved. That can happen by mistake, or because someone was pressured. Ask calmly and follow your organization’s process.' },
    ],
    decisions: [
      { label: 'Tell the employee they caused a breach', safe: false, response: 'A sign-in alert alone does not prove what happened or who is responsible. Start with a neutral question and keep the facts separate from assumptions.' },
      { label: 'Delete the sign-in record and move on', safe: false, response: 'Deleting the record removes useful context. Keep the original evidence intact and record what you observed.' },
      { label: 'Keep the record and calmly confirm what happened', safe: true, response: 'Good call. Preserve the record, ask the account owner without blame, and follow your team’s response process.' },
    ],
    takeaway: 'A sign-in alert is a clue, not proof of what happened or who is responsible.',
    tips: ['Keep useful records as they are.', 'Ask clear questions without blame.', 'Use your team’s process before taking action.'],
  },
  {
    title: 'An unexpected file-sharing email',
    story: 'A message says a partner shared an urgent document with you. You were not expecting a file and do not recognize the sender.',
    hint: 'Look for details that do not match what you expected, then verify the message using contact information you already trust.',
    clues: [
      { title: 'The sender', detail: 'The display name looks familiar, but the full email address is different from the one your organization normally uses.' },
      { title: 'The request', detail: 'The note says you must sign in immediately or lose access. You were not told to expect this document.' },
      { title: 'The usual process', detail: 'Your team has a known way to contact the partner and report suspicious messages.' },
    ],
    decisions: [
      { label: 'Open the link to see where it goes', safe: false, response: 'An unexpected link can lead somewhere unsafe. You do not need to open it to report your concern.' },
      { label: 'Forward the message to the whole team', safe: false, response: 'Forwarding can expose others to the same risky link. Use your organization’s reporting process instead.' },
      { label: 'Do not open it; report it using the usual process', safe: true, response: 'Good call. Keep the original message and report it through a known, trusted channel. If needed, contact the partner using details you already have.' },
    ],
    takeaway: 'When a message is unexpected, verify it through a contact method you already trust.',
    tips: ['Do not open unexpected links or files.', 'Keep the original message for review.', 'Report it through your organization’s known process.'],
  },
  {
    title: 'A request for a sign-in code',
    story: 'Someone claiming to be from technical support calls and asks you to read out a one-time sign-in code that just arrived on your phone.',
    hint: 'A one-time code is like a temporary password. Keep it private and check unexpected requests through a known support channel.',
    clues: [
      { title: 'The caller', detail: 'You did not request help and did not expect this call. The caller says the request is urgent.' },
      { title: 'The code', detail: 'The message says the code is for signing in and should not be shared with anyone.' },
      { title: 'The safe contact', detail: 'Your organization has a published help-desk number or support channel you can use to check the request.' },
    ],
    decisions: [
      { label: 'Read the code so support can finish quickly', safe: false, response: 'A one-time code can let someone sign in as you. A real support person should not need you to reveal it.' },
      { label: 'Share a screenshot of the code with the caller', safe: false, response: 'A screenshot reveals the same secret as reading the code aloud. Do not send or share it.' },
      { label: 'Do not share it; contact support using the known number', safe: true, response: 'Good call. Keep the code private and verify the request using the support contact details you already trust.' },
    ],
    takeaway: 'A one-time sign-in code is private. Never share it with a caller or in a message.',
    tips: ['Do not read out or forward sign-in codes.', 'End unexpected urgent requests.', 'Contact support through a known channel.'],
  },
];

function getScenario(index: number) {
  const scenario = scenarios[index];
  if (!scenario) throw new Error(`Unknown practice scenario: ${index}`);
  return scenario;
}

export function PracticeLab() {
  const [scenarioIndex, setScenarioIndex] = useState(0);
  const [opened, setOpened] = useState<number[]>([]);
  const [decision, setDecision] = useState<number | null>(null);
  const [completedScenarios, setCompletedScenarios] = useState<number[]>([]);
  const scenario = getScenario(scenarioIndex);
  const selectedDecision = decision === null ? undefined : scenario.decisions[decision];
  const allCluesOpen = opened.length === scenario.clues.length;

  function reset() {
    setOpened([]);
    setDecision(null);
    setCompletedScenarios(current => current.filter(index => index !== scenarioIndex));
  }

  function selectScenario(index: number) {
    setScenarioIndex(index);
    setOpened([]);
    setDecision(null);
  }

  function restartCourse() {
    setCompletedScenarios([]);
    setScenarioIndex(0);
    setOpened([]);
    setDecision(null);
  }

  function toggleClue(index: number) {
    setOpened(current => current.includes(index) ? current.filter(item => item !== index) : [...current, index]);
  }

  function chooseDecision(index: number) {
    const safeChoice = scenario.decisions[index]?.safe;
    setDecision(index);
    setCompletedScenarios(current => {
      const completed = current.filter(item => item !== scenarioIndex);
      return safeChoice ? [...completed, scenarioIndex] : completed;
    });
  }

  return <>
    <div className="page-heading practice-heading">
      <div>
        <div className="eyebrow">LEARN BY TRYING / PRACTICE ONLY</div>
        <h1>Practice Lab</h1>
        <p>Choose a made-up situation, inspect the clues, and practice a careful first response.</p>
      </div>
      <span className="practice-badge"><Sparkles size={14}/> Safe to explore</span>
    </div>
    <section className="practice-scenarios" aria-labelledby="practice-scenarios-title">
      <div>
        <div className="eyebrow">PICK A SITUATION</div>
        <h2 id="practice-scenarios-title">What would you like to practice?</h2>
        <span className="practice-scenario-progress" role="progressbar" aria-label="Practice situations completed" aria-valuemin={0} aria-valuemax={scenarios.length} aria-valuenow={completedScenarios.length}>{completedScenarios.length} of {scenarios.length} completed</span>
      </div>
      <div className="practice-scenario-options">
        {scenarios.map((item, index) => (
          <button
            type="button"
            className={`practice-scenario-option ${scenarioIndex === index ? 'selected' : ''}`}
            key={item.title}
            aria-pressed={scenarioIndex === index}
            onClick={() => selectScenario(index)}
          >
            <span className="practice-scenario-number">{completedScenarios.includes(index) ? <Check size={12} aria-hidden="true"/> : index + 1}</span>
            <span>{item.title}</span>
            {completedScenarios.includes(index) && <span className="practice-scenario-done">Complete</span>}
          </button>
        ))}
      </div>
    </section>
    <section className="practice-layout">
      <article className="practice-scene">
        <div aria-live="polite" aria-atomic="true">
          <div className="scene-topline">
            <span className="scene-icon"><CircleAlert size={18}/></span>
            <div><span className="eyebrow">FICTIONAL SCENARIO {String(scenarioIndex + 1).padStart(2, '0')}</span><h2>{scenario.title}</h2></div>
          </div>
          <p className="scene-story">{scenario.story}</p>
        </div>
        <div className="clue-heading">
          <strong>Inspect the clues</strong>
          <span aria-live="polite">{opened.length} of {scenario.clues.length} opened</span>
          <button type="button" className="practice-clue-toggle" aria-controls="practice-clue-list" aria-expanded={allCluesOpen} onClick={() => setOpened(allCluesOpen ? [] : scenario.clues.map((_, index) => index))}>
            {allCluesOpen ? 'Hide all' : 'Show all'}
          </button>
        </div>
        <div className="clue-list" id="practice-clue-list">{scenario.clues.map((clue, index) => {
          const isOpen = opened.includes(index);
          return <div className={`clue-card ${isOpen ? 'open' : ''}`} key={clue.title}>
            <button type="button" className="clue-toggle" onClick={() => toggleClue(index)} aria-expanded={isOpen}>
              <span className="clue-number">{isOpen ? <Check size={13}/> : String(index + 1)}</span>
              <span>{clue.title}</span>
              <span className="clue-action">{isOpen ? 'Hide' : 'Read clue'}</span>
            </button>
            {isOpen && <p className="clue-detail">{clue.detail}</p>}
          </div>;
        })}</div>
        <details className="practice-hint">
          <summary>Need a hint?</summary>
          <p>{scenario.hint}</p>
        </details>
        <div className="decision-block">
          <div className="clue-heading"><strong>What would you do first?</strong><span>Choose an option to see the coaching</span></div>
          <div className="decision-list">{scenario.decisions.map((item, index) => (
            <button type="button" key={item.label} className={`decision-button ${decision === index ? 'selected' : ''}`} aria-pressed={decision === index} onClick={() => chooseDecision(index)}>
              <span className="decision-radio" aria-hidden="true">{decision === index && <i/>}</span>{item.label}<ArrowRight size={15} aria-hidden="true"/>
            </button>
          ))}</div>
          {selectedDecision && <div className={`decision-feedback ${selectedDecision.safe ? 'good' : 'coach'}`} role="status">
            <span className="feedback-icon">{selectedDecision.safe ? <ShieldCheck size={17}/> : <CircleAlert size={17}/>}</span>
            <div><strong>{selectedDecision.safe ? 'A careful first step' : 'Try thinking about safety first'}</strong><p>{selectedDecision.response}</p></div>
          </div>}
        </div>
        <div className="practice-actions">
          <span>{selectedDecision ? (selectedDecision.safe ? 'Scenario complete' : 'You can change your choice any time') : 'No score. Just a chance to practice.'}</span>
          <button type="button" className="button secondary" onClick={reset}><RotateCcw size={14}/> Start over</button>
          {selectedDecision?.safe && scenarioIndex < scenarios.length - 1 && <button type="button" className="button primary" onClick={() => selectScenario(scenarioIndex + 1)}>Next situation <ArrowRight size={14}/></button>}
        </div>
      </article>
      <aside className="practice-side">
        <section className="panel set-guidance-card" aria-label="Practice set guidance">
          <div className="panel-heading">
            <div>
              <div className="eyebrow">SET GUIDANCE</div>
              <h2>Work through this set</h2>
            </div>
            <ShieldCheck size={17} className="muted-icon"/>
          </div>
          <ol className="set-guidance-list">
            <li><strong>Inspect</strong><span>Open the clues and separate facts from assumptions.</span></li>
            <li><strong>Choose</strong><span>Pick the first response that keeps people and records safe.</span></li>
            <li><strong>Reflect</strong><span>Use the coaching and takeaway to improve your next choice.</span></li>
          </ol>
        </section>
        <section className="panel learning-card">
          <div className="panel-heading"><div><div className="eyebrow">THE TAKEAWAY</div><h2>Pause, preserve, ask</h2></div><ShieldCheck size={17} className="muted-icon"/></div>
          <p>{scenario.takeaway}</p>
          <ul>{scenario.tips.map(tip => <li key={tip}>{tip}</li>)}</ul>
        </section>
        <div className="practice-privacy"><ShieldCheck size={16}/><div><strong>This stays in your browser</strong><p>The situations are fictional. Your choices and progress are not sent, saved, or added to your ARES workspace. Progress resets when you leave this page.</p></div></div>
        <p className="practice-disclaimer">This lesson is for learning. It does not inspect a device, contact an account, or change settings.</p>
      </aside>
    </section>
    {completedScenarios.length === scenarios.length && <section className="practice-completion" role="status">
      <span className="practice-completion-icon"><ShieldCheck size={19}/></span>
      <div>
        <div className="eyebrow">PRACTICE COMPLETE</div>
        <h2>You worked through every situation</h2>
        <p>You practiced pausing, keeping useful information, and checking through a trusted person or process.</p>
      </div>
      <div className="practice-completion-actions">
        <button type="button" className="button secondary" onClick={restartCourse}><RotateCcw size={14}/> Practice again</button>
        <Link to="/" className="button primary">Back to ARES home <ArrowRight size={14}/></Link>
      </div>
    </section>}
  </>;
}
