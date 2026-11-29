mod demo_inbound_ecdh;
mod demo_inbound_pq;
mod demo_outbound_ecdh;
mod demo_outbound_pq;

fn main() {
    println!("=== Demo 1: Inbound (ETH -> LEZ) Classical ECDH + Viewing Key + zkVM Mint ===");
    demo_inbound_ecdh::run();

    println!(
        "\n=== Demo 2: Inbound (ETH -> LEZ) Post-Quantum ML-KEM-512 + Viewing Key + zkVM Mint ==="
    );
    demo_inbound_pq::run();

    println!("\n=== Demo 3: Outbound (LEZ -> ETH) Classical ECDH + Viewing Key + zkVM Escrow Release ===");
    demo_outbound_ecdh::run();

    println!("\n=== Demo 4: Outbound (LEZ -> ETH) Post-Quantum ML-KEM-512 + Viewing Key + zkVM Escrow Release ===");
    demo_outbound_pq::run();
}
