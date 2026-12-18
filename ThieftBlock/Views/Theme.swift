import SwiftUI

public enum TBTheme {
    public static let canvas = Color(red: 0.06, green: 0.07, blue: 0.10)
    public static let panel = Color(red: 0.10, green: 0.11, blue: 0.16)
    public static let panelElevated = Color(red: 0.13, green: 0.15, blue: 0.21)
    public static let glassBorder = Color.white.opacity(0.11)
    public static let hairline = Color.white.opacity(0.08)

    public static let accent = Color(red: 0.28, green: 0.54, blue: 1.0)
    public static let good = Color(red: 0.19, green: 0.82, blue: 0.35)
    public static let warning = Color(red: 1.0, green: 0.62, blue: 0.04)
    public static let critical = Color(red: 1.0, green: 0.27, blue: 0.23)
    public static let textPrimary = Color.white.opacity(0.95)
    public static let textSecondary = Color.white.opacity(0.58)
    public static let textMuted = Color.white.opacity(0.40)

    public static func color(fromHex hex: String) -> Color {
        var cleaned = hex.trimmingCharacters(in: .whitespacesAndNewlines)
        if cleaned.hasPrefix("#") {
            cleaned.removeFirst()
        }
        guard cleaned.count == 6, let val = UInt64(cleaned, radix: 16) else {
            return accent
        }
        let r = Double((val >> 16) & 0xFF) / 255.0
        let g = Double((val >> 8) & 0xFF) / 255.0
        let b = Double(val & 0xFF) / 255.0
        return Color(red: r, green: g, blue: b)
    }
}

public struct PulsingStatusDot: View {
    public var color: Color
    public var size: CGFloat = 8

    public init(color: Color, size: CGFloat = 8) {
        self.color = color
        self.size = size
    }

    public var body: some View {
        // Static two-ring LED indicator: crisp aesthetic with zero continuous CoreAnimation/GPU redraw overhead
        ZStack {
            Circle()
                .fill(color.opacity(0.24))
                .frame(width: size * 2.0, height: size * 2.0)

            Circle()
                .fill(color)
                .frame(width: size, height: size)
        }
        .frame(width: size * 2.3, height: size * 2.3)
    }
}

public struct VerdictChip: View {
    public let verdict: AccessVerdict
    private let intervention: InterventionOutcome?
    @ObservedObject private var l10n = LocalizationManager.shared

    public init(verdict: AccessVerdict, intervention: InterventionOutcome? = nil) {
        self.verdict = verdict
        self.intervention = intervention
    }

    private var tint: Color {
        if intervention == .failed { return TBTheme.critical }
        switch verdict {
        case .allowed: return TBTheme.good
        case .held: return TBTheme.warning
        case .stopped: return TBTheme.critical
        case .watched: return TBTheme.accent
        }
    }

    public var body: some View {
        HStack(spacing: 5) {
            Circle()
                .fill(tint)
                .frame(width: 5.5, height: 5.5)
            Text((intervention?.label(l10n.activeLanguage) ?? verdict.localizedBadgeText(lang: l10n.activeLanguage)).uppercased())
                .font(.system(size: 10, weight: .bold, design: .monospaced))
                .tracking(0.7)
                .lineLimit(1)
        }
        .fixedSize(horizontal: true, vertical: false)
        .foregroundStyle(tint)
        .padding(.horizontal, 8)
        .padding(.vertical, 4)
        .background(
            RoundedRectangle(cornerRadius: 6, style: .continuous)
                .fill(tint.opacity(0.14))
        )
        .overlay(
            RoundedRectangle(cornerRadius: 6, style: .continuous)
                .strokeBorder(tint.opacity(0.38), lineWidth: 1)
        )
    }
}

public struct GlassCardModifier: ViewModifier {
    var cornerRadius: CGFloat = 14
    var borderTint: Color = TBTheme.glassBorder

    public func body(content: Content) -> some View {
        content
            .background(
                RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
                    .fill(
                        LinearGradient(
                            colors: [
                                TBTheme.panelElevated.opacity(0.92),
                                TBTheme.panel.opacity(0.95)
                            ],
                            startPoint: .topLeading,
                            endPoint: .bottomTrailing
                        )
                    )
            )
            .overlay(
                RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
                    .strokeBorder(borderTint, lineWidth: 1)
            )
    }
}

public extension View {
    func tbGlassCard(cornerRadius: CGFloat = 14, borderTint: Color = TBTheme.glassBorder) -> some View {
        modifier(GlassCardModifier(cornerRadius: cornerRadius, borderTint: borderTint))
    }
}
