"use client";

import { useEffect, useRef } from "react";
import { cn } from "cn";
import datacenterBackdrop from "@/assets/datacenter-backdrop.jpg";

// 8x8 Bayer ordered dithering threshold matrix normalized to (0, 1).
const BAYER8 = new Float32Array(
  [
    0, 32, 8, 40, 2, 34, 10, 42,
    48, 16, 56, 24, 50, 18, 58, 26,
    12, 44, 4, 36, 14, 46, 6, 38,
    60, 28, 52, 20, 62, 30, 54, 22,
    3, 35, 11, 43, 1, 33, 9, 41,
    51, 19, 59, 27, 49, 17, 57, 25,
    15, 47, 7, 39, 13, 45, 5, 37,
    63, 31, 55, 23, 61, 29, 53, 21,
  ].map((v) => (v + 0.5) / 64),
);

const GRID_W = 720;
const GRID_H = 405;

type Point = readonly [number, number];

type ConduitPath = {
  points: readonly Point[];
  speed: number;
  offset: number;
  tail: number;
};

// Telemetry pulse paths aligned directly to the overhead cable gantries and
// raised-floor conduits in datacenter-backdrop.jpg.
const CONDUIT_PATHS: readonly ConduitPath[] = [
  // Left overhead cable gantry -> central network core
  { points: [[0.14, 0.39], [0.37, 0.69], [0.47, 0.70]], speed: 0.16, offset: 0.08, tail: 0.18 },
  // Right overhead cable gantry -> central network core
  { points: [[0.86, 0.39], [0.63, 0.69], [0.53, 0.70]], speed: 0.16, offset: 0.58, tail: 0.18 },
  // Central network core -> left raised-floor conduit
  { points: [[0.45, 0.87], [0.27, 1.0]], speed: 0.21, offset: 0.24, tail: 0.22 },
  // Central network core -> right raised-floor conduit
  { points: [[0.55, 0.87], [0.73, 1.0]], speed: 0.21, offset: 0.74, tail: 0.22 },
  // Central aisle optical backbone
  { points: [[0.50, 0.88], [0.50, 1.0]], speed: 0.18, offset: 0.42, tail: 0.20 },
];

type Segment = { x0: number; y0: number; x1: number; y1: number; len: number; acc: number };

function compilePath(points: readonly Point[]): { segments: Segment[]; totalLen: number } {
  const segments: Segment[] = [];
  let acc = 0;
  for (let i = 0; i < points.length - 1; i++) {
    const [ax, ay] = points[i]!;
    const [bx, by] = points[i + 1]!;
    const x0 = ax * GRID_W;
    const y0 = ay * GRID_H;
    const x1 = bx * GRID_W;
    const y1 = by * GRID_H;
    const len = Math.hypot(x1 - x0, y1 - y0);
    segments.push({ x0, y0, x1, y1, len, acc });
    acc += len;
  }
  return { segments, totalLen: acc };
}

function pointAt(segments: Segment[], totalLen: number, progress: number): [number, number] {
  const target = Math.max(0, Math.min(1, progress)) * totalLen;
  for (const seg of segments) {
    if (target <= seg.acc + seg.len || seg === segments[segments.length - 1]) {
      const local = seg.len > 0 ? Math.max(0, Math.min(1, (target - seg.acc) / seg.len)) : 0;
      return [seg.x0 + (seg.x1 - seg.x0) * local, seg.y0 + (seg.y1 - seg.y0) * local];
    }
  }
  return [0, 0];
}

function clamp01(v: number) {
  return v < 0 ? 0 : v > 1 ? 1 : v;
}

/**
 * Live Bayer 8x8 ordered-dithered datacenter backdrop.
 * Samples the generated monochrome architectural datacenter illustration and
 * runs a real-time Bayer 8x8 halftone pass with radial telemetry scan waves
 * illuminating the artwork's server louvers, sleek halftone conduit pulses
 * along the overhead cable trays & floor grates, and breathing upper mist grain.
 */
export function HardwareBackdrop({ className }: { className?: string }) {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext("2d", { alpha: true });
    if (!ctx) return;

    canvas.width = GRID_W;
    canvas.height = GRID_H;

    let cancelled = false;
    let ready = false;
    let rafId = 0;
    let lastDraw = 0;
    const startTime = performance.now();
    const motionQuery = window.matchMedia("(prefers-reduced-motion: reduce)");
    let reducedMotion = motionQuery.matches;

    const compiled = CONDUIT_PATHS.map((path) => ({ path, ...compilePath(path.points) }));

    // Offscreen dynamic signal canvas (strictly slender halftone pulses, never opaque shapes).
    const signalCanvas = document.createElement("canvas");
    signalCanvas.width = GRID_W;
    signalCanvas.height = GRID_H;
    const pctx = signalCanvas.getContext("2d", { willReadFrequently: true });
    if (!pctx) return;

    const total = GRID_W * GRID_H;
    const baseInk = new Float32Array(total);
    const distFromCore = new Float32Array(total);
    const nyLUT = new Float32Array(GRID_H);
    const outImage = ctx.createImageData(GRID_W, GRID_H);
    const outData = outImage.data;

    // Precompute normalized radial distance from the central core monolith (0.50, 0.74).
    const coreX = 0.5;
    const coreY = 0.74;
    for (let y = 0; y < GRID_H; y++) {
      const ny = (y + 0.5) / GRID_H;
      nyLUT[y] = ny;
      const row = y * GRID_W;
      for (let x = 0; x < GRID_W; x++) {
        const nx = (x + 0.5) / GRID_W;
        distFromCore[row + x] = Math.hypot((nx - coreX) * 1.15, (ny - coreY) * 1.45);
      }
    }

    const drawFrame = (now: number) => {
      if (cancelled) return;
      const t = reducedMotion ? 2.2 : (now - startTime) * 0.001;

      // Render slender 1.4px telemetry pulses aligned to the image's cable gantries & floor channels.
      pctx.clearRect(0, 0, GRID_W, GRID_H);
      for (const { path, segments, totalLen } of compiled) {
        if (!segments.length || totalLen <= 0) continue;
        const cycle = (path.offset + t * path.speed) % 1.45;
        if (cycle > 1.25) continue;
        const head = Math.min(1, cycle);
        const tail = Math.max(0, cycle - path.tail);
        if (head <= tail) continue;

        const steps = 6;
        for (let s = 0; s < steps; s++) {
          const p0 = tail + ((head - tail) * s) / steps;
          const p1 = tail + ((head - tail) * (s + 1)) / steps;
          const [ax, ay] = pointAt(segments, totalLen, p0);
          const [bx, by] = pointAt(segments, totalLen, p1);
          const intensity = ((s + 1) / steps) * 0.44;
          pctx.strokeStyle = `rgba(255, 0, 0, ${intensity.toFixed(3)})`;
          pctx.lineWidth = 1.6;
          pctx.beginPath();
          pctx.moveTo(ax, ay);
          pctx.lineTo(bx, by);
          pctx.stroke();
        }
      }

      const signalData = pctx.getImageData(0, 0, GRID_W, GRID_H).data;

      // Slow dual telemetry scan waves radiating outward from the datacenter core.
      const waveA = (t * 0.18) % 1.15;
      const waveB = (t * 0.18 + 0.575) % 1.15;

      for (let y = 0; y < GRID_H; y++) {
        const ny = nyLUT[y]!;
        const bayerRow = (y & 7) << 3;
        const row = y * GRID_W;
        // Subtle living mist grain in the bright upper sky & horizon.
        const skyWave = 0.011 * Math.sin(t * 0.52 + ny * 5.6);
        const verticalAlpha = 36 + 52 * clamp01((ny - 0.12) / 0.88);

        for (let x = 0; x < GRID_W; x++) {
          const idx = row + x;
          const p = idx << 2;
          const art = baseInk[idx]!;
          const pulse = signalData[p]! / 255;

          // Radial audit scan waves softly illuminate the generated artwork's actual geometry.
          const d = distFromCore[idx]!;
          const ringA = Math.exp(-Math.pow((d - waveA) * 14, 2));
          const ringB = Math.exp(-Math.pow((d - waveB) * 16, 2)) * 0.65;
          const scan = Math.max(ringA, ringB);
          // Accentuate real artwork linework & louvers as the scan ring passes across them.
          const scanBoost = scan * (0.04 + art * 0.42);

          // Gentle animated halftone drift in the airy sky so nothing looks frozen.
          const skyGrain =
            (0.018 + skyWave * Math.sin(x * 0.016 - t * 0.34)) *
            (0.35 + 0.65 * clamp01(ny / 0.55));

          const ink = clamp01(art + scanBoost + pulse * 0.52 + skyGrain);
          const threshold = BAYER8[bayerRow + (x & 7)]!;

          if (ink > threshold) {
            const accent = Math.max(pulse, scan * art * 1.15);
            if (accent > 0.14) {
              // Muted architectural steel-cobalt halftone glint.
              const m = clamp01((accent - 0.12) * 1.85);
              outData[p] = (72 - m * 34) | 0;
              outData[p + 1] = (86 + m * 8) | 0;
              outData[p + 2] = (106 + m * 76) | 0;
              outData[p + 3] = Math.min(142, (verticalAlpha + m * 46) | 0);
            } else {
              // Cool editorial slate halftone dot (clean light-mode print aesthetic).
              outData[p] = 68;
              outData[p + 1] = 80;
              outData[p + 2] = 98;
              outData[p + 3] = Math.min(118, (verticalAlpha + art * 26) | 0);
            }
          } else {
            outData[p] = 0;
            outData[p + 1] = 0;
            outData[p + 2] = 0;
            outData[p + 3] = 0;
          }
        }
      }

      ctx.putImageData(outImage, 0, 0);
    };

    const tick = (now: number) => {
      rafId = 0;
      if (cancelled || reducedMotion || document.hidden) return;
      if (now - lastDraw >= 42) {
        lastDraw = now;
        drawFrame(now);
      }
      if (!reducedMotion && !document.hidden) {
        rafId = window.requestAnimationFrame(tick);
      }
    };

    const startLoop = () => {
      if (cancelled) return;
      ready = true;
      drawFrame(performance.now());
      if (!reducedMotion && !document.hidden && !rafId) {
        rafId = window.requestAnimationFrame(tick);
      }
    };

    // Load the generated monochrome datacenter image and extract its normalized ink heightmap.
    const img = new Image();
    img.decoding = "async";
    img.onload = () => {
      if (cancelled) return;
      const sampleCanvas = document.createElement("canvas");
      sampleCanvas.width = GRID_W;
      sampleCanvas.height = GRID_H;
      const sctx = sampleCanvas.getContext("2d");
      if (!sctx) return;

      sctx.fillStyle = "#ffffff";
      sctx.fillRect(0, 0, GRID_W, GRID_H);
      sctx.drawImage(img, 0, 0, GRID_W, GRID_H);
      const pixels = sctx.getImageData(0, 0, GRID_W, GRID_H).data;

      for (let i = 0; i < total; i++) {
        const p = i << 2;
        const lum = (pixels[p]! * 0.299 + pixels[p + 1]! * 0.587 + pixels[p + 2]! * 0.114) / 255;
        // High-key tonal curve: keeps pure white upper mist clean while giving server-rack
        // louvers, cable trays, and floor grates rich Bayer halftone definition.
        const rawDarkness = clamp01(1 - lum);
        baseInk[i] = rawDarkness > 0.008 ? Math.pow(clamp01(rawDarkness * 1.95), 0.78) * 0.78 : 0;
      }

      startLoop();
    };
    img.onerror = () => {
      // Graceful fallback if image load is interrupted: still render subtle sky halftone grain.
      startLoop();
    };
    img.src = datacenterBackdrop.src;

    const onVisibility = () => {
      if (document.hidden) {
        if (rafId) {
          window.cancelAnimationFrame(rafId);
          rafId = 0;
        }
      } else if (ready && !reducedMotion && !rafId) {
        rafId = window.requestAnimationFrame(tick);
      }
    };
    const onMotionChange = (event: MediaQueryListEvent) => {
      reducedMotion = event.matches;
      if (reducedMotion) {
        if (rafId) {
          window.cancelAnimationFrame(rafId);
          rafId = 0;
        }
        if (ready && !cancelled) drawFrame(performance.now());
      } else if (ready && !document.hidden && !rafId) {
        rafId = window.requestAnimationFrame(tick);
      }
    };
    document.addEventListener("visibilitychange", onVisibility);
    motionQuery.addEventListener("change", onMotionChange);

    return () => {
      cancelled = true;
      if (rafId) window.cancelAnimationFrame(rafId);
      document.removeEventListener("visibilitychange", onVisibility);
      motionQuery.removeEventListener("change", onMotionChange);
    };
  }, []);

  return (
    <div
      aria-hidden="true"
      className={cn(
        "pointer-events-none absolute inset-0 z-0 overflow-hidden rounded-[inherit] select-none",
        className,
      )}
    >
      <div className="sticky top-0 h-svh w-full">
        <canvas
          ref={canvasRef}
          className="dither-canvas h-full w-full object-cover object-bottom"
        />
      </div>
    </div>
  );
}
