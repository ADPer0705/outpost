import QRCode from 'qrcode';
import { useMemo } from 'react';

interface QRCodeSVGProps {
  uri: string;
}

export function QRCodeSVG({ uri }: QRCodeSVGProps) {
  const { size, pathData } = useMemo(() => {
    const qr = QRCode.create(uri, { errorCorrectionLevel: 'M' });
    const count = qr.modules.size;
    const margin = 2;
    const total = count + margin * 2;
    const parts: string[] = [];

    for (let r = 0; r < count; r++) {
      for (let c = 0; c < count; c++) {
        if (qr.modules.get(r, c)) {
          parts.push(`M${c + margin},${r + margin}h1v1h-1z`);
        }
      }
    }

    return { size: total, pathData: parts.join('') };
  }, [uri]);

  return (
    <div className="qr-frame">
      <svg
        className="qr-svg"
        viewBox={`0 0 ${size} ${size}`}
        role="img"
        aria-label="TOTP authenticator QR code"
      >
        <path d={pathData} fill="currentColor" />
      </svg>
    </div>
  );
}
