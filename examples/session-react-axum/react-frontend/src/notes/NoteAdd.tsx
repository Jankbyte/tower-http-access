import { useState, type SubmitEvent } from 'react';
import { Link, useNavigate } from 'react-router';
import CenteredPage from '../components/centered/CenteredPage';
import CardPane from '../components/card/CardPane';
import type NoteClient from './NoteClient';
import type { Note } from './NoteClient';
import styles from './NotesPage.module.css';

function validateNote(note: Note): string | null {
  if (!note.title) return 'Please enter a title.';
  return null;
}

export default function NoteAdd({ noteClient }: { noteClient: NoteClient }) {
  const navigate = useNavigate();
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState('');

  async function addNote(event: SubmitEvent<HTMLFormElement>) {
    event.preventDefault();
    if (saving) return;
    const data = new FormData(event.currentTarget);
    const note: Note = {
      title: String(data.get('title') ?? '').trim(),
      content: String(data.get('content') ?? ''),
    };
    const validationError = validateNote(note);
    if (validationError) {
      setError(validationError);
      return;
    }
    setSaving(true);
    setError('');
    try {
      const id = await noteClient.create(note);
      await navigate(`../${id}`, { relative: 'path', replace: true });
    } catch (error) {
      setError(error instanceof Error ? error.message : 'Unable to add note.');
      setSaving(false);
    }
  }

  return (
    <CenteredPage>
      <CardPane className={styles.card}>
        <h1>Add note</h1>
        <form className={styles.form} onSubmit={addNote} aria-busy={saving}>
          <fieldset disabled={saving}>
            <label>Title<input name="title" required /></label>
            <label>Content<textarea name="content" rows={5} /></label>
          </fieldset>
          {error && <p role="alert">{error}</p>}
          <div className={styles.actions}>
            <button className={styles.primary} type="submit" disabled={saving}>{saving ? 'Saving…' : 'Save note'}</button>
            {!saving && <Link className={styles.cancel} to=".." relative="path">Cancel</Link>}
          </div>
        </form>
      </CardPane>
    </CenteredPage>
  );
}
