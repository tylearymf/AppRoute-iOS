import SwiftUI
import UIKit

enum GlassTheme {
    static let accent = Color(red: 0.24, green: 0.56, blue: 1.0)
    static let cyan = Color(red: 0.12, green: 0.78, blue: 0.92)
    static let violet = Color(red: 0.48, green: 0.36, blue: 1.0)
    static let mint = Color(red: 0.14, green: 0.82, blue: 0.62)
    static let coral = Color(red: 1.0, green: 0.42, blue: 0.42)

    static func backgroundTop(_ scheme: ColorScheme) -> Color {
        scheme == .dark
            ? Color(red: 0.055, green: 0.075, blue: 0.14)
            : Color(red: 0.91, green: 0.95, blue: 1.0)
    }

    static func backgroundBottom(_ scheme: ColorScheme) -> Color {
        scheme == .dark
            ? Color(red: 0.09, green: 0.06, blue: 0.17)
            : Color(red: 0.96, green: 0.92, blue: 1.0)
    }
}

// MARK: - Ambient Canvas

struct AuroraBackground: View {
    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var isAnimating = false

    var body: some View {
        GeometryReader { proxy in
            ZStack {
                LinearGradient(
                    colors: [GlassTheme.backgroundTop(colorScheme), GlassTheme.backgroundBottom(colorScheme)],
                    startPoint: .topLeading,
                    endPoint: .bottomTrailing
                )

                Circle()
                    .fill(RadialGradient(colors: [GlassTheme.accent.opacity(colorScheme == .dark ? 0.48 : 0.32), .clear], center: .center, startRadius: 4, endRadius: 230))
                    .frame(width: 460, height: 460)
                    .position(x: proxy.size.width * 0.12 + (isAnimating ? 34 : -10), y: proxy.size.height * 0.13 + (isAnimating ? 22 : -18))

                Circle()
                    .fill(RadialGradient(colors: [GlassTheme.violet.opacity(colorScheme == .dark ? 0.40 : 0.26), .clear], center: .center, startRadius: 4, endRadius: 240))
                    .frame(width: 480, height: 480)
                    .position(x: proxy.size.width * 0.98 + (isAnimating ? -42 : 12), y: proxy.size.height * 0.36 + (isAnimating ? -28 : 24))

                Circle()
                    .fill(RadialGradient(colors: [GlassTheme.cyan.opacity(colorScheme == .dark ? 0.26 : 0.22), .clear], center: .center, startRadius: 4, endRadius: 210))
                    .frame(width: 420, height: 420)
                    .position(x: proxy.size.width * 0.25 + (isAnimating ? 30 : -20), y: proxy.size.height * 0.82 + (isAnimating ? -24 : 30))

                RoundedRectangle(cornerRadius: 80, style: .continuous)
                    .fill(GlassTheme.mint.opacity(colorScheme == .dark ? 0.12 : 0.12))
                    .frame(width: 320, height: 160)
                    .rotationEffect(.degrees(-28))
                    .blur(radius: 50)
                    .position(x: proxy.size.width * 0.82, y: proxy.size.height * 0.68)
            }
        }
        .ignoresSafeArea()
        .allowsHitTesting(false)
        .onAppear {
            guard !reduceMotion else { return }
            withAnimation(.easeInOut(duration: 10).repeatForever(autoreverses: true)) {
                isAnimating = true
            }
        }
    }
}

extension View {
    func glassCanvas() -> some View {
        background(AuroraBackground())
    }
}

// MARK: - Liquid Glass Surface

struct LiquidGlassModifier<S: Shape>: ViewModifier {
    let shape: S
    var tint: Color? = nil
    var interactive: Bool = false
    var borderStrength: Double = 0.24

    @ViewBuilder
    func body(content: Content) -> some View {
        #if compiler(>=6.2)
        if #available(iOS 26.0, *) {
            nativeGlass(content)
        } else {
            fallbackGlass(content)
        }
        #else
        fallbackGlass(content)
        #endif
    }

    #if compiler(>=6.2)
    private func nativeGlass(_ content: Content) -> some View {
        let glass: Glass = {
            var g: Glass = .regular
            if let tint {
                g = g.tint(tint.opacity(0.18))
            }
            if interactive {
                g = g.interactive()
            }
            return g
        }()
        return content.glassEffect(glass, in: shape)
    }
    #endif

    private func fallbackGlass(_ content: Content) -> some View {
        content
            .background {
                ZStack {
                    shape.fill(.ultraThinMaterial)
                    shape.fill(
                        LinearGradient(
                            colors: [Color.white.opacity(0.20), Color.white.opacity(0.03), Color.white.opacity(0.08)],
                            startPoint: .topLeading,
                            endPoint: .bottomTrailing
                        )
                    )
                    if let tint {
                        shape.fill(tint.opacity(0.08))
                    }
                }
            }
            .overlay {
                shape.stroke(
                    LinearGradient(
                        colors: [Color.white.opacity(borderStrength + 0.12), Color.white.opacity(0.06), tint?.opacity(0.28) ?? Color.white.opacity(borderStrength)],
                        startPoint: .topLeading,
                        endPoint: .bottomTrailing
                    ),
                    lineWidth: 0.9
                )
            }
            .shadow(color: Color.black.opacity(0.14), radius: 24, x: 0, y: 12)
            .shadow(color: (tint ?? GlassTheme.accent).opacity(0.08), radius: 12, x: 0, y: 4)
    }
}

extension View {
    func liquidGlass<S: Shape>(in shape: S, tint: Color? = nil, interactive: Bool = false, borderStrength: Double = 0.24) -> some View {
        modifier(LiquidGlassModifier(shape: shape, tint: tint, interactive: interactive, borderStrength: borderStrength))
    }
}

// MARK: - Buttons & Controls

private struct GlassFallbackButtonStyle: ButtonStyle {
    let prominent: Bool
    let tint: Color

    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .font(.subheadline.weight(.semibold))
            .foregroundStyle(prominent ? Color.white : Color.primary)
            .padding(.horizontal, 16)
            .padding(.vertical, 11)
            .background {
                if prominent {
                    Capsule().fill(
                        LinearGradient(colors: [tint, tint.opacity(0.78)], startPoint: .topLeading, endPoint: .bottomTrailing)
                    )
                } else {
                    Capsule().fill(.ultraThinMaterial)
                    Capsule().fill(tint.opacity(0.09))
                }
            }
            .overlay {
                Capsule().stroke(Color.white.opacity(prominent ? 0.36 : 0.20), lineWidth: 0.8)
            }
            .shadow(color: prominent ? tint.opacity(0.28) : Color.black.opacity(0.10), radius: 12, y: 5)
            .scaleEffect(configuration.isPressed ? 0.97 : 1)
            .opacity(configuration.isPressed ? 0.88 : 1)
            .animation(.spring(response: 0.25, dampingFraction: 0.8), value: configuration.isPressed)
    }
}

extension View {
    @ViewBuilder
    func glassButton(prominent: Bool = false, tint: Color = GlassTheme.accent) -> some View {
        #if compiler(>=6.2)
        if #available(iOS 26.0, *) {
            if prominent {
                self.buttonStyle(.glassProminent).tint(tint)
            } else {
                self.buttonStyle(.glass).tint(tint)
            }
        } else {
            self.buttonStyle(GlassFallbackButtonStyle(prominent: prominent, tint: tint))
        }
        #else
        self.buttonStyle(GlassFallbackButtonStyle(prominent: prominent, tint: tint))
        #endif
    }
}

struct GlassSegmentedControl<Value: Hashable>: View {
    struct Option {
        let value: Value
        let title: String
        var icon: String? = nil
    }

    let options: [Option]
    @Binding var selection: Value
    var tint: Color = GlassTheme.accent
    @Namespace private var namespace

    var body: some View {
        HStack(spacing: 2) {
            ForEach(Array(options.enumerated()), id: \.offset) { _, option in
                Button {
                    withAnimation(.spring(response: 0.32, dampingFraction: 0.86)) {
                        selection = option.value
                    }
                } label: {
                    HStack(spacing: 5) {
                        if let icon = option.icon {
                            Image(systemName: icon)
                                .font(.caption2.weight(.bold))
                        }
                        Text(option.title)
                            .font(.caption.weight(.semibold))
                            .lineLimit(1)
                    }
                    .foregroundStyle(selection == option.value ? tint : Color.secondary)
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 9)
                    .contentShape(Capsule())
                    .background {
                        if selection == option.value {
                            Capsule()
                                .fill(tint.opacity(0.17))
                                .overlay { Capsule().stroke(tint.opacity(0.28), lineWidth: 0.8) }
                                .matchedGeometryEffect(id: "activeSegment", in: namespace)
                        }
                    }
                }
                .buttonStyle(.plain)
            }
        }
        .padding(4)
        .liquidGlass(in: Capsule(), tint: tint, interactive: true)
    }
}

struct GlassTextFieldModifier: ViewModifier {
    func body(content: Content) -> some View {
        content
            .padding(.horizontal, 14)
            .padding(.vertical, 12)
            .background(Color.white.opacity(0.08), in: RoundedRectangle(cornerRadius: 16, style: .continuous))
            .background(.ultraThinMaterial, in: RoundedRectangle(cornerRadius: 16, style: .continuous))
            .overlay {
                RoundedRectangle(cornerRadius: 16, style: .continuous)
                    .stroke(Color.primary.opacity(0.14), lineWidth: 0.8)
            }
    }
}

extension View {
    func glassField() -> some View {
        modifier(GlassTextFieldModifier())
    }
}

// MARK: - Reusable Cards & Labels

struct GlassCard<Content: View>: View {
    var cornerRadius: CGFloat = 28
    var padding: CGFloat = 18
    var tint: Color? = nil
    var content: Content

    init(cornerRadius: CGFloat = 28, padding: CGFloat = 18, tint: Color? = nil, @ViewBuilder content: () -> Content) {
        self.cornerRadius = cornerRadius
        self.padding = padding
        self.tint = tint
        self.content = content()
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            content
        }
        .padding(padding)
        .frame(maxWidth: .infinity, alignment: .leading)
        .liquidGlass(in: RoundedRectangle(cornerRadius: cornerRadius, style: .continuous), tint: tint)
    }
}

struct GlassIconBadge: View {
    let icon: String
    var color: Color = GlassTheme.accent
    var size: CGFloat = 44

    var body: some View {
        ZStack {
            RoundedRectangle(cornerRadius: size * 0.32, style: .continuous)
                .fill(
                    LinearGradient(
                        colors: [color.opacity(0.28), color.opacity(0.10)],
                        startPoint: .topLeading,
                        endPoint: .bottomTrailing
                    )
                )
            RoundedRectangle(cornerRadius: size * 0.32, style: .continuous)
                .stroke(color.opacity(0.26), lineWidth: 0.8)
            Image(systemName: icon)
                .font(.system(size: size * 0.44, weight: .semibold))
                .foregroundStyle(color)
        }
        .frame(width: size, height: size)
    }
}

struct GlassPill: View {
    let text: String
    var color: Color = GlassTheme.accent
    var icon: String? = nil

    var body: some View {
        HStack(spacing: 4) {
            if let icon {
                Image(systemName: icon)
                    .font(.system(size: 9, weight: .bold))
            }
            Text(text)
                .font(.caption2.weight(.semibold))
        }
        .foregroundStyle(color)
        .padding(.horizontal, 9)
        .padding(.vertical, 5)
        .background(color.opacity(0.13), in: Capsule())
        .overlay { Capsule().stroke(color.opacity(0.22), lineWidth: 0.6) }
    }
}

struct GlassSectionHeader<Trailing: View>: View {
    let title: String
    var subtitle: String? = nil
    var icon: String? = nil
    var iconColor: Color = GlassTheme.accent
    var trailing: Trailing

    init(
        _ title: String,
        subtitle: String? = nil,
        icon: String? = nil,
        iconColor: Color = GlassTheme.accent,
        @ViewBuilder trailing: () -> Trailing
    ) {
        self.title = title
        self.subtitle = subtitle
        self.icon = icon
        self.iconColor = iconColor
        self.trailing = trailing()
    }

    var body: some View {
        HStack(spacing: 12) {
            if let icon {
                GlassIconBadge(icon: icon, color: iconColor, size: 40)
            }
            VStack(alignment: .leading, spacing: 2) {
                Text(title)
                    .font(.headline.weight(.semibold))
                if let subtitle {
                    Text(subtitle)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .lineLimit(2)
                }
            }
            Spacer(minLength: 8)
            trailing
        }
    }
}

extension GlassSectionHeader where Trailing == EmptyView {
    init(
        _ title: String,
        subtitle: String? = nil,
        icon: String? = nil,
        iconColor: Color = GlassTheme.accent
    ) {
        self.init(title, subtitle: subtitle, icon: icon, iconColor: iconColor) {
            EmptyView()
        }
    }
}

struct GlassEmptyState: View {
    let icon: String
    let title: String
    let message: String
    var color: Color = GlassTheme.accent

    var body: some View {
        VStack(spacing: 10) {
            GlassIconBadge(icon: icon, color: color, size: 50)
            Text(title)
                .font(.subheadline.weight(.semibold))
            Text(message)
                .font(.caption)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
                .fixedSize(horizontal: false, vertical: true)
        }
        .frame(maxWidth: .infinity)
        .padding(.vertical, 10)
    }
}

struct GlassSheetHeader: View {
    let icon: String
    let title: String
    let message: String
    var tint: Color = GlassTheme.accent

    var body: some View {
        GlassCard(tint: tint) {
            HStack(spacing: 14) {
                GlassIconBadge(icon: icon, color: tint, size: 54)
                VStack(alignment: .leading, spacing: 4) {
                    Text(title)
                        .font(.title3.weight(.bold))
                    Text(message)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
        }
    }
}

struct GlassCloseButton: View {
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            Image(systemName: "xmark")
                .font(.caption.weight(.bold))
                .frame(width: 32, height: 32)
                .liquidGlass(in: Circle(), interactive: true)
        }
        .buttonStyle(.plain)
        .accessibilityLabel("关闭")
    }
}
