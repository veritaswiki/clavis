import type { SVGProps } from 'react';
import {
  ICON_VIEWBOX,
  SHARED_ICON_PATHS,
  type IconElementDef,
  type SharedIconName,
} from '@clavis/shared/icons';

type Props = SVGProps<SVGSVGElement>;

function renderIconElement(el: IconElementDef, index: number) {
  if (el.tag === 'path') return <path key={index} d={el.d} />;
  if (el.tag === 'circle') return <circle key={index} cx={el.cx} cy={el.cy} r={el.r} />;
  return <rect key={index} x={el.x} y={el.y} width={el.width} height={el.height} rx={el.rx} />;
}

function createSharedIcon(name: SharedIconName) {
  return function SharedIcon(props: Props) {
    return (
      <svg
        viewBox={ICON_VIEWBOX}
        fill="none"
        stroke="currentColor"
        strokeWidth={1.8}
        strokeLinecap="round"
        strokeLinejoin="round"
        aria-hidden="true"
        {...props}
      >
        {SHARED_ICON_PATHS[name].map(renderIconElement)}
      </svg>
    );
  };
}

export const KeyIcon = createSharedIcon('key');
export const LockIcon = createSharedIcon('lock');
export const UnlockIcon = createSharedIcon('unlock');
export const ShieldIcon = createSharedIcon('shield');
export const ChromeIcon = createSharedIcon('chrome');
export const CopyIcon = createSharedIcon('copy');
export const CheckIcon = createSharedIcon('check');
export const ExternalIcon = createSharedIcon('arrowUpRight');
export const RefreshIcon = createSharedIcon('refresh');
export const SettingsIcon = createSharedIcon('settings');
export const GlobeIcon = createSharedIcon('globe');
export const VaultIcon = createSharedIcon('vault');
