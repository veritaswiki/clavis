import { createRoot } from 'react-dom/client';
import { Options } from './Options';
import '../styles.css';

const root = document.getElementById('root');
if (!root) throw new Error('Missing #root');
createRoot(root).render(<Options />);
