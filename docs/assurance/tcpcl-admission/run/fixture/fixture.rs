// SPDX-License-Identifier: Apache-2.0
// Record actual evaluation order. Each operand returns one independent input bit.
fn take(mask: usize, i: usize, order: &mut Vec<usize>) -> bool {
    order.push(i);
    matches!(mask & (1 << i), 1..)
}

fn form0(mask:usize) {let mut order=Vec::new(); let answer = (take(mask,0,&mut order) as u8) == 1; println!("0,{},{},{:?}",mask,answer as u8,order);}
fn form1(mask:usize) {let mut order=Vec::new(); let answer = match () { () if !(take(mask,0,&mut order)) => true, _ => false }; println!("1,{},{},{:?}",mask,answer as u8,order);}
fn form2(mask:usize) {let mut order=Vec::new(); let answer = match () { () if (!(take(mask,0,&mut order)) && !(take(mask,1,&mut order))) => true, _ => false }; println!("2,{},{},{:?}",mask,answer as u8,order);}
fn form3(mask:usize) {let mut order=Vec::new(); let answer = match () { () if (!(take(mask,0,&mut order)) && take(mask,1,&mut order)) => true, _ => false }; println!("3,{},{},{:?}",mask,answer as u8,order);}
fn form4(mask:usize) {let mut order=Vec::new(); let answer = match () { () if ((!(take(mask,0,&mut order)) && take(mask,1,&mut order)) && take(mask,2,&mut order)) => true, _ => false }; println!("4,{},{},{:?}",mask,answer as u8,order);}
fn form5(mask:usize) {let mut order=Vec::new(); let answer = match () { () if ((take(mask,0,&mut order) && take(mask,1,&mut order)) && take(mask,2,&mut order)) => true, _ => false }; println!("5,{},{},{:?}",mask,answer as u8,order);}
fn form6(mask:usize) {let mut order=Vec::new(); let answer = match () { () if (take(mask,0,&mut order) && !(take(mask,1,&mut order))) => true, _ => false }; println!("6,{},{},{:?}",mask,answer as u8,order);}
fn form7(mask:usize) {let mut order=Vec::new(); let answer = match () { () if (take(mask,0,&mut order) && take(mask,1,&mut order)) => true, _ => false }; println!("7,{},{},{:?}",mask,answer as u8,order);}
fn form8(mask:usize) {let mut order=Vec::new(); let answer = match () { () if take(mask,0,&mut order) => true, _ => false }; println!("8,{},{},{:?}",mask,answer as u8,order);}
fn form9(mask:usize) {let mut order=Vec::new(); let answer = match () { () if (take(mask,0,&mut order) || take(mask,1,&mut order)) => true, _ => false }; println!("9,{},{},{:?}",mask,answer as u8,order);}
fn form10(mask:usize) {let mut order=Vec::new(); let answer = if !(take(mask,0,&mut order)) {true} else {false}; println!("10,{},{},{:?}",mask,answer as u8,order);}
fn form11(mask:usize) {let mut order=Vec::new(); let answer = if (!(take(mask,0,&mut order)) && !(take(mask,1,&mut order))) {true} else {false}; println!("11,{},{},{:?}",mask,answer as u8,order);}
fn form12(mask:usize) {let mut order=Vec::new(); let answer = if (!(take(mask,0,&mut order)) && take(mask,1,&mut order)) {true} else {false}; println!("12,{},{},{:?}",mask,answer as u8,order);}
fn form13(mask:usize) {let mut order=Vec::new(); let answer = if ((!(take(mask,0,&mut order)) && !(take(mask,1,&mut order))) && take(mask,2,&mut order)) {true} else {false}; println!("13,{},{},{:?}",mask,answer as u8,order);}
fn form14(mask:usize) {let mut order=Vec::new(); let answer = if (((take(mask,0,&mut order) && !(take(mask,1,&mut order))) && take(mask,2,&mut order)) && take(mask,3,&mut order)) {true} else {false}; println!("14,{},{},{:?}",mask,answer as u8,order);}
fn form15(mask:usize) {let mut order=Vec::new(); let answer = if ((take(mask,0,&mut order) && !(take(mask,1,&mut order))) && take(mask,2,&mut order)) {true} else {false}; println!("15,{},{},{:?}",mask,answer as u8,order);}
fn form16(mask:usize) {let mut order=Vec::new(); let answer = if ((take(mask,0,&mut order) && take(mask,1,&mut order)) && !(take(mask,2,&mut order))) {true} else {false}; println!("16,{},{},{:?}",mask,answer as u8,order);}
fn form17(mask:usize) {let mut order=Vec::new(); let answer = if ((take(mask,0,&mut order) && take(mask,1,&mut order)) && take(mask,2,&mut order)) {true} else {false}; println!("17,{},{},{:?}",mask,answer as u8,order);}
fn form18(mask:usize) {let mut order=Vec::new(); let answer = if ((take(mask,0,&mut order) && take(mask,1,&mut order)) && ((take(mask,2,&mut order) || take(mask,3,&mut order)) || !(take(mask,4,&mut order)))) {true} else {false}; println!("18,{},{},{:?}",mask,answer as u8,order);}
fn form19(mask:usize) {let mut order=Vec::new(); let answer = if (take(mask,0,&mut order) && !((take(mask,1,&mut order) && take(mask,2,&mut order)))) {true} else {false}; println!("19,{},{},{:?}",mask,answer as u8,order);}
fn form20(mask:usize) {let mut order=Vec::new(); let answer = if (take(mask,0,&mut order) && !(take(mask,1,&mut order))) {true} else {false}; println!("20,{},{},{:?}",mask,answer as u8,order);}
fn form21(mask:usize) {let mut order=Vec::new(); let answer = if (take(mask,0,&mut order) && take(mask,1,&mut order)) {true} else {false}; println!("21,{},{},{:?}",mask,answer as u8,order);}
fn form22(mask:usize) {let mut order=Vec::new(); let answer = if (take(mask,0,&mut order) && (!(take(mask,1,&mut order)) || !(take(mask,2,&mut order)))) {true} else {false}; println!("22,{},{},{:?}",mask,answer as u8,order);}
fn form23(mask:usize) {let mut order=Vec::new(); let answer = if (take(mask,0,&mut order) && (!(take(mask,1,&mut order)) || ((!(take(mask,2,&mut order)) && take(mask,3,&mut order)) && !(take(mask,4,&mut order))))) {true} else {false}; println!("23,{},{},{:?}",mask,answer as u8,order);}
fn form24(mask:usize) {let mut order=Vec::new(); let answer = if (take(mask,0,&mut order) && (!(take(mask,1,&mut order)) || take(mask,2,&mut order))) {true} else {false}; println!("24,{},{},{:?}",mask,answer as u8,order);}
fn form25(mask:usize) {let mut order=Vec::new(); let answer = if (take(mask,0,&mut order) && (take(mask,1,&mut order) || !(take(mask,2,&mut order)))) {true} else {false}; println!("25,{},{},{:?}",mask,answer as u8,order);}
fn form26(mask:usize) {let mut order=Vec::new(); let answer = if (take(mask,0,&mut order) && (take(mask,1,&mut order) || take(mask,2,&mut order))) {true} else {false}; println!("26,{},{},{:?}",mask,answer as u8,order);}
fn form27(mask:usize) {let mut order=Vec::new(); let answer = if (take(mask,0,&mut order) && ((take(mask,1,&mut order) || !(take(mask,2,&mut order))) || take(mask,3,&mut order))) {true} else {false}; println!("27,{},{},{:?}",mask,answer as u8,order);}
fn form28(mask:usize) {let mut order=Vec::new(); let answer = if (take(mask,0,&mut order) && ((take(mask,1,&mut order) || take(mask,2,&mut order)) || take(mask,3,&mut order))) {true} else {false}; println!("28,{},{},{:?}",mask,answer as u8,order);}
fn form29(mask:usize) {let mut order=Vec::new(); let answer = if ((take(mask,0,&mut order) || take(mask,1,&mut order)) && !(take(mask,2,&mut order))) {true} else {false}; println!("29,{},{},{:?}",mask,answer as u8,order);}
fn form30(mask:usize) {let mut order=Vec::new(); let answer = if ((take(mask,0,&mut order) || take(mask,1,&mut order)) && take(mask,2,&mut order)) {true} else {false}; println!("30,{},{},{:?}",mask,answer as u8,order);}
fn form31(mask:usize) {let mut order=Vec::new(); let answer = if take(mask,0,&mut order) {true} else {false}; println!("31,{},{},{:?}",mask,answer as u8,order);}
fn form32(mask:usize) {let mut order=Vec::new(); let answer = if (!(take(mask,0,&mut order)) || !(take(mask,1,&mut order))) {true} else {false}; println!("32,{},{},{:?}",mask,answer as u8,order);}
fn form33(mask:usize) {let mut order=Vec::new(); let answer = if (!(take(mask,0,&mut order)) || take(mask,1,&mut order)) {true} else {false}; println!("33,{},{},{:?}",mask,answer as u8,order);}
fn form34(mask:usize) {let mut order=Vec::new(); let answer = if ((!(take(mask,0,&mut order)) && take(mask,1,&mut order)) || take(mask,2,&mut order)) {true} else {false}; println!("34,{},{},{:?}",mask,answer as u8,order);}
fn form35(mask:usize) {let mut order=Vec::new(); let answer = if ((take(mask,0,&mut order) && take(mask,1,&mut order)) || !(take(mask,2,&mut order))) {true} else {false}; println!("35,{},{},{:?}",mask,answer as u8,order);}
fn form36(mask:usize) {let mut order=Vec::new(); let answer = if (take(mask,0,&mut order) || !(take(mask,1,&mut order))) {true} else {false}; println!("36,{},{},{:?}",mask,answer as u8,order);}
fn form37(mask:usize) {let mut order=Vec::new(); let answer = if (take(mask,0,&mut order) || (take(mask,1,&mut order) && !(take(mask,2,&mut order)))) {true} else {false}; println!("37,{},{},{:?}",mask,answer as u8,order);}
fn form38(mask:usize) {let mut order=Vec::new(); let answer = if (take(mask,0,&mut order) || (take(mask,1,&mut order) && take(mask,2,&mut order))) {true} else {false}; println!("38,{},{},{:?}",mask,answer as u8,order);}
fn form39(mask:usize) {let mut order=Vec::new(); let answer = if (take(mask,0,&mut order) || take(mask,1,&mut order)) {true} else {false}; println!("39,{},{},{:?}",mask,answer as u8,order);}
fn form40(mask:usize) {let mut order=Vec::new(); let answer = if ((!(take(mask,0,&mut order)) || !(take(mask,1,&mut order))) || !(take(mask,2,&mut order))) {true} else {false}; println!("40,{},{},{:?}",mask,answer as u8,order);}
fn form41(mask:usize) {let mut order=Vec::new(); let answer = if ((!(take(mask,0,&mut order)) || !(take(mask,1,&mut order))) || take(mask,2,&mut order)) {true} else {false}; println!("41,{},{},{:?}",mask,answer as u8,order);}
fn form42(mask:usize) {let mut order=Vec::new(); let answer = if ((!(take(mask,0,&mut order)) || take(mask,1,&mut order)) || (take(mask,2,&mut order) && take(mask,3,&mut order))) {true} else {false}; println!("42,{},{},{:?}",mask,answer as u8,order);}
fn form43(mask:usize) {let mut order=Vec::new(); let answer = if ((!(take(mask,0,&mut order)) || take(mask,1,&mut order)) || take(mask,2,&mut order)) {true} else {false}; println!("43,{},{},{:?}",mask,answer as u8,order);}
fn form44(mask:usize) {let mut order=Vec::new(); let answer = if ((take(mask,0,&mut order) || !(take(mask,1,&mut order))) || !(take(mask,2,&mut order))) {true} else {false}; println!("44,{},{},{:?}",mask,answer as u8,order);}
fn form45(mask:usize) {let mut order=Vec::new(); let answer = if ((take(mask,0,&mut order) || !(take(mask,1,&mut order))) || take(mask,2,&mut order)) {true} else {false}; println!("45,{},{},{:?}",mask,answer as u8,order);}
fn form46(mask:usize) {let mut order=Vec::new(); let answer = if ((take(mask,0,&mut order) || take(mask,1,&mut order)) || !(take(mask,2,&mut order))) {true} else {false}; println!("46,{},{},{:?}",mask,answer as u8,order);}
fn form47(mask:usize) {let mut order=Vec::new(); let answer = if ((take(mask,0,&mut order) || take(mask,1,&mut order)) || (!(take(mask,2,&mut order)) && !(take(mask,3,&mut order)))) {true} else {false}; println!("47,{},{},{:?}",mask,answer as u8,order);}
fn form48(mask:usize) {let mut order=Vec::new(); let answer = if ((take(mask,0,&mut order) || take(mask,1,&mut order)) || (take(mask,2,&mut order) && !(take(mask,3,&mut order)))) {true} else {false}; println!("48,{},{},{:?}",mask,answer as u8,order);}
fn form49(mask:usize) {let mut order=Vec::new(); let answer = if ((take(mask,0,&mut order) || take(mask,1,&mut order)) || (take(mask,2,&mut order) && take(mask,3,&mut order))) {true} else {false}; println!("49,{},{},{:?}",mask,answer as u8,order);}
fn form50(mask:usize) {let mut order=Vec::new(); let answer = if ((take(mask,0,&mut order) || take(mask,1,&mut order)) || take(mask,2,&mut order)) {true} else {false}; println!("50,{},{},{:?}",mask,answer as u8,order);}
fn form51(mask:usize) {let mut order=Vec::new(); let answer = if (((!(take(mask,0,&mut order)) || !(take(mask,1,&mut order))) || take(mask,2,&mut order)) || take(mask,3,&mut order)) {true} else {false}; println!("51,{},{},{:?}",mask,answer as u8,order);}
fn form52(mask:usize) {let mut order=Vec::new(); let answer = if (((!(take(mask,0,&mut order)) || take(mask,1,&mut order)) || !(take(mask,2,&mut order))) || take(mask,3,&mut order)) {true} else {false}; println!("52,{},{},{:?}",mask,answer as u8,order);}
fn form53(mask:usize) {let mut order=Vec::new(); let answer = if (((!(take(mask,0,&mut order)) || take(mask,1,&mut order)) || take(mask,2,&mut order)) || take(mask,3,&mut order)) {true} else {false}; println!("53,{},{},{:?}",mask,answer as u8,order);}
fn form54(mask:usize) {let mut order=Vec::new(); let answer = if (((take(mask,0,&mut order) || !(take(mask,1,&mut order))) || !(take(mask,2,&mut order))) || take(mask,3,&mut order)) {true} else {false}; println!("54,{},{},{:?}",mask,answer as u8,order);}
fn form55(mask:usize) {let mut order=Vec::new(); let answer = if (((take(mask,0,&mut order) || !(take(mask,1,&mut order))) || take(mask,2,&mut order)) || !(take(mask,3,&mut order))) {true} else {false}; println!("55,{},{},{:?}",mask,answer as u8,order);}
fn form56(mask:usize) {let mut order=Vec::new(); let answer = if (((take(mask,0,&mut order) || !(take(mask,1,&mut order))) || take(mask,2,&mut order)) || take(mask,3,&mut order)) {true} else {false}; println!("56,{},{},{:?}",mask,answer as u8,order);}
fn form57(mask:usize) {let mut order=Vec::new(); let answer = if (((take(mask,0,&mut order) || take(mask,1,&mut order)) || (take(mask,2,&mut order) && take(mask,3,&mut order))) || (take(mask,4,&mut order) && take(mask,5,&mut order))) {true} else {false}; println!("57,{},{},{:?}",mask,answer as u8,order);}
fn form58(mask:usize) {let mut order=Vec::new(); let answer = if (((take(mask,0,&mut order) || take(mask,1,&mut order)) || (take(mask,2,&mut order) && take(mask,3,&mut order))) || take(mask,4,&mut order)) {true} else {false}; println!("58,{},{},{:?}",mask,answer as u8,order);}
fn form59(mask:usize) {let mut order=Vec::new(); let answer = if (((take(mask,0,&mut order) || take(mask,1,&mut order)) || take(mask,2,&mut order)) || take(mask,3,&mut order)) {true} else {false}; println!("59,{},{},{:?}",mask,answer as u8,order);}
fn form60(mask:usize) {let mut order=Vec::new(); let answer = if ((((!(take(mask,0,&mut order)) || !(take(mask,1,&mut order))) || !(take(mask,2,&mut order))) || take(mask,3,&mut order)) || take(mask,4,&mut order)) {true} else {false}; println!("60,{},{},{:?}",mask,answer as u8,order);}
fn form61(mask:usize) {let mut order=Vec::new(); let answer = if ((((!(take(mask,0,&mut order)) || !(take(mask,1,&mut order))) || take(mask,2,&mut order)) || take(mask,3,&mut order)) || !(take(mask,4,&mut order))) {true} else {false}; println!("61,{},{},{:?}",mask,answer as u8,order);}
fn form62(mask:usize) {let mut order=Vec::new(); let answer = if ((((take(mask,0,&mut order) || !(take(mask,1,&mut order))) || !(take(mask,2,&mut order))) || take(mask,3,&mut order)) || !(take(mask,4,&mut order))) {true} else {false}; println!("62,{},{},{:?}",mask,answer as u8,order);}
fn form63(mask:usize) {let mut order=Vec::new(); let answer = if ((((take(mask,0,&mut order) || take(mask,1,&mut order)) || !(take(mask,2,&mut order))) || !(take(mask,3,&mut order))) || take(mask,4,&mut order)) {true} else {false}; println!("63,{},{},{:?}",mask,answer as u8,order);}
fn form64(mask:usize) {let mut order=Vec::new(); let answer = if ((((take(mask,0,&mut order) || take(mask,1,&mut order)) || !(take(mask,2,&mut order))) || take(mask,3,&mut order)) || take(mask,4,&mut order)) {true} else {false}; println!("64,{},{},{:?}",mask,answer as u8,order);}
fn form65(mask:usize) {let mut order=Vec::new(); let answer = if ((((take(mask,0,&mut order) || take(mask,1,&mut order)) || take(mask,2,&mut order)) || take(mask,3,&mut order)) || (!(take(mask,4,&mut order)) && !(take(mask,5,&mut order)))) {true} else {false}; println!("65,{},{},{:?}",mask,answer as u8,order);}
fn form66(mask:usize) {let mut order=Vec::new(); let answer = if ((((take(mask,0,&mut order) || take(mask,1,&mut order)) || take(mask,2,&mut order)) || take(mask,3,&mut order)) || take(mask,4,&mut order)) {true} else {false}; println!("66,{},{},{:?}",mask,answer as u8,order);}
fn form67(mask:usize) {let mut order=Vec::new(); let answer = if (((((take(mask,0,&mut order) || !(take(mask,1,&mut order))) || !(take(mask,2,&mut order))) || !(take(mask,3,&mut order))) || !(take(mask,4,&mut order))) || take(mask,5,&mut order)) {true} else {false}; println!("67,{},{},{:?}",mask,answer as u8,order);}
fn form68(mask:usize) {let mut order=Vec::new(); let answer = if (((((take(mask,0,&mut order) || take(mask,1,&mut order)) || take(mask,2,&mut order)) || take(mask,3,&mut order)) || !(take(mask,4,&mut order))) || take(mask,5,&mut order)) {true} else {false}; println!("68,{},{},{:?}",mask,answer as u8,order);}
fn form69(mask:usize) {let mut order=Vec::new(); let answer = if ((((((take(mask,0,&mut order) || take(mask,1,&mut order)) || take(mask,2,&mut order)) || take(mask,3,&mut order)) || take(mask,4,&mut order)) || take(mask,5,&mut order)) || take(mask,6,&mut order)) {true} else {false}; println!("69,{},{},{:?}",mask,answer as u8,order);}
fn form70(mask:usize) {let mut order=Vec::new(); let answer = (!(take(mask,0,&mut order)) && take(mask,1,&mut order)); println!("70,{},{},{:?}",mask,answer as u8,order);}
fn form71(mask:usize) {let mut order=Vec::new(); let answer = (!(take(mask,0,&mut order)) && (take(mask,1,&mut order) || (take(mask,2,&mut order) && take(mask,3,&mut order)))); println!("71,{},{},{:?}",mask,answer as u8,order);}
fn form72(mask:usize) {let mut order=Vec::new(); let answer = ((((((take(mask,0,&mut order) && take(mask,1,&mut order)) && take(mask,2,&mut order)) && take(mask,3,&mut order)) && take(mask,4,&mut order)) && take(mask,5,&mut order)) && take(mask,6,&mut order)); println!("72,{},{},{:?}",mask,answer as u8,order);}
fn form73(mask:usize) {let mut order=Vec::new(); let answer = (((((take(mask,0,&mut order) && take(mask,1,&mut order)) && take(mask,2,&mut order)) && take(mask,3,&mut order)) && take(mask,4,&mut order)) && !(take(mask,5,&mut order))); println!("73,{},{},{:?}",mask,answer as u8,order);}
fn form74(mask:usize) {let mut order=Vec::new(); let answer = ((((take(mask,0,&mut order) && take(mask,1,&mut order)) && take(mask,2,&mut order)) && take(mask,3,&mut order)) && !(take(mask,4,&mut order))); println!("74,{},{},{:?}",mask,answer as u8,order);}
fn form75(mask:usize) {let mut order=Vec::new(); let answer = ((((take(mask,0,&mut order) && take(mask,1,&mut order)) && take(mask,2,&mut order)) && take(mask,3,&mut order)) && take(mask,4,&mut order)); println!("75,{},{},{:?}",mask,answer as u8,order);}
fn form76(mask:usize) {let mut order=Vec::new(); let answer = (((take(mask,0,&mut order) && !(take(mask,1,&mut order))) && !(take(mask,2,&mut order))) && !(take(mask,3,&mut order))); println!("76,{},{},{:?}",mask,answer as u8,order);}
fn form77(mask:usize) {let mut order=Vec::new(); let answer = (((take(mask,0,&mut order) && take(mask,1,&mut order)) && !(take(mask,2,&mut order))) && !(take(mask,3,&mut order))); println!("77,{},{},{:?}",mask,answer as u8,order);}
fn form78(mask:usize) {let mut order=Vec::new(); let answer = (((take(mask,0,&mut order) && take(mask,1,&mut order)) && !(take(mask,2,&mut order))) && take(mask,3,&mut order)); println!("78,{},{},{:?}",mask,answer as u8,order);}
fn form79(mask:usize) {let mut order=Vec::new(); let answer = (((take(mask,0,&mut order) && take(mask,1,&mut order)) && take(mask,2,&mut order)) && !(take(mask,3,&mut order))); println!("79,{},{},{:?}",mask,answer as u8,order);}
fn form80(mask:usize) {let mut order=Vec::new(); let answer = (((take(mask,0,&mut order) && take(mask,1,&mut order)) && take(mask,2,&mut order)) && take(mask,3,&mut order)); println!("80,{},{},{:?}",mask,answer as u8,order);}
fn form81(mask:usize) {let mut order=Vec::new(); let answer = (((take(mask,0,&mut order) && take(mask,1,&mut order)) && take(mask,2,&mut order)) && (!(take(mask,3,&mut order)) || take(mask,4,&mut order))); println!("81,{},{},{:?}",mask,answer as u8,order);}
fn form82(mask:usize) {let mut order=Vec::new(); let answer = (((take(mask,0,&mut order) && (take(mask,1,&mut order) || take(mask,2,&mut order))) && !(take(mask,3,&mut order))) && !(take(mask,4,&mut order))); println!("82,{},{},{:?}",mask,answer as u8,order);}
fn form83(mask:usize) {let mut order=Vec::new(); let answer = ((((take(mask,0,&mut order) || take(mask,1,&mut order)) && !(take(mask,2,&mut order))) && !(take(mask,3,&mut order))) && !(take(mask,4,&mut order))); println!("83,{},{},{:?}",mask,answer as u8,order);}
fn form84(mask:usize) {let mut order=Vec::new(); let answer = ((take(mask,0,&mut order) && !(take(mask,1,&mut order))) && take(mask,2,&mut order)); println!("84,{},{},{:?}",mask,answer as u8,order);}
fn form85(mask:usize) {let mut order=Vec::new(); let answer = ((take(mask,0,&mut order) && take(mask,1,&mut order)) && take(mask,2,&mut order)); println!("85,{},{},{:?}",mask,answer as u8,order);}
fn form86(mask:usize) {let mut order=Vec::new(); let answer = ((take(mask,0,&mut order) && take(mask,1,&mut order)) && (!(take(mask,2,&mut order)) || !(take(mask,3,&mut order)))); println!("86,{},{},{:?}",mask,answer as u8,order);}
fn form87(mask:usize) {let mut order=Vec::new(); let answer = ((take(mask,0,&mut order) && take(mask,1,&mut order)) && (!(take(mask,2,&mut order)) || take(mask,3,&mut order))); println!("87,{},{},{:?}",mask,answer as u8,order);}
fn form88(mask:usize) {let mut order=Vec::new(); let answer = (((!(take(mask,0,&mut order)) || take(mask,1,&mut order)) && take(mask,2,&mut order)) && !(take(mask,3,&mut order))); println!("88,{},{},{:?}",mask,answer as u8,order);}
fn form89(mask:usize) {let mut order=Vec::new(); let answer = (((take(mask,0,&mut order) || take(mask,1,&mut order)) && take(mask,2,&mut order)) && take(mask,3,&mut order)); println!("89,{},{},{:?}",mask,answer as u8,order);}
fn form90(mask:usize) {let mut order=Vec::new(); let answer = (take(mask,0,&mut order) && !(take(mask,1,&mut order))); println!("90,{},{},{:?}",mask,answer as u8,order);}
fn form91(mask:usize) {let mut order=Vec::new(); let answer = (take(mask,0,&mut order) && take(mask,1,&mut order)); println!("91,{},{},{:?}",mask,answer as u8,order);}
fn form92(mask:usize) {let mut order=Vec::new(); let answer = (take(mask,0,&mut order) && (take(mask,1,&mut order) || take(mask,2,&mut order))); println!("92,{},{},{:?}",mask,answer as u8,order);}
fn form93(mask:usize) {let mut order=Vec::new(); let answer = (take(mask,0,&mut order) && (((!(take(mask,1,&mut order)) || !(take(mask,2,&mut order))) || take(mask,3,&mut order)) || take(mask,4,&mut order))); println!("93,{},{},{:?}",mask,answer as u8,order);}
fn form94(mask:usize) {let mut order=Vec::new(); let answer = (!(take(mask,0,&mut order)) || !(take(mask,1,&mut order))); println!("94,{},{},{:?}",mask,answer as u8,order);}
fn form95(mask:usize) {let mut order=Vec::new(); let answer = (!(take(mask,0,&mut order)) || (!(take(mask,1,&mut order)) && take(mask,2,&mut order))); println!("95,{},{},{:?}",mask,answer as u8,order);}
fn form96(mask:usize) {let mut order=Vec::new(); let answer = (!(take(mask,0,&mut order)) || ((take(mask,1,&mut order) && !(take(mask,2,&mut order))) && take(mask,3,&mut order))); println!("96,{},{},{:?}",mask,answer as u8,order);}
fn form97(mask:usize) {let mut order=Vec::new(); let answer = (!(take(mask,0,&mut order)) || take(mask,1,&mut order)); println!("97,{},{},{:?}",mask,answer as u8,order);}
fn form98(mask:usize) {let mut order=Vec::new(); let answer = (!((take(mask,0,&mut order) || (take(mask,1,&mut order) && !(take(mask,2,&mut order))))) || take(mask,3,&mut order)); println!("98,{},{},{:?}",mask,answer as u8,order);}
fn form99(mask:usize) {let mut order=Vec::new(); let answer = ((take(mask,0,&mut order) && take(mask,1,&mut order)) || take(mask,2,&mut order)); println!("99,{},{},{:?}",mask,answer as u8,order);}
fn form100(mask:usize) {let mut order=Vec::new(); let answer = (take(mask,0,&mut order) || !(take(mask,1,&mut order))); println!("100,{},{},{:?}",mask,answer as u8,order);}
fn form101(mask:usize) {let mut order=Vec::new(); let answer = (take(mask,0,&mut order) || (take(mask,1,&mut order) && take(mask,2,&mut order))); println!("101,{},{},{:?}",mask,answer as u8,order);}
fn form102(mask:usize) {let mut order=Vec::new(); let answer = (take(mask,0,&mut order) || (take(mask,1,&mut order) && (take(mask,2,&mut order) || take(mask,3,&mut order)))); println!("102,{},{},{:?}",mask,answer as u8,order);}
fn form103(mask:usize) {let mut order=Vec::new(); let answer = (take(mask,0,&mut order) || take(mask,1,&mut order)); println!("103,{},{},{:?}",mask,answer as u8,order);}
fn form104(mask:usize) {let mut order=Vec::new(); let mut answer = false; while !(take(mask,0,&mut order)) {answer = true; break;} println!("104,{},{},{:?}",mask,answer as u8,order);}
fn form105(mask:usize) {let mut order=Vec::new(); let mut answer = false; while (take(mask,0,&mut order) && take(mask,1,&mut order)) {answer = true; break;} println!("105,{},{},{:?}",mask,answer as u8,order);}
fn form106(mask:usize) {let mut order=Vec::new(); let mut answer = false; while take(mask,0,&mut order) {answer = true; break;} println!("106,{},{},{:?}",mask,answer as u8,order);}
fn main(){for mask in 0..2 { form0(mask); }
for mask in 0..2 { form1(mask); }
for mask in 0..4 { form2(mask); }
for mask in 0..4 { form3(mask); }
for mask in 0..8 { form4(mask); }
for mask in 0..8 { form5(mask); }
for mask in 0..4 { form6(mask); }
for mask in 0..4 { form7(mask); }
for mask in 0..2 { form8(mask); }
for mask in 0..4 { form9(mask); }
for mask in 0..2 { form10(mask); }
for mask in 0..4 { form11(mask); }
for mask in 0..4 { form12(mask); }
for mask in 0..8 { form13(mask); }
for mask in 0..16 { form14(mask); }
for mask in 0..8 { form15(mask); }
for mask in 0..8 { form16(mask); }
for mask in 0..8 { form17(mask); }
for mask in 0..32 { form18(mask); }
for mask in 0..8 { form19(mask); }
for mask in 0..4 { form20(mask); }
for mask in 0..4 { form21(mask); }
for mask in 0..8 { form22(mask); }
for mask in 0..32 { form23(mask); }
for mask in 0..8 { form24(mask); }
for mask in 0..8 { form25(mask); }
for mask in 0..8 { form26(mask); }
for mask in 0..16 { form27(mask); }
for mask in 0..16 { form28(mask); }
for mask in 0..8 { form29(mask); }
for mask in 0..8 { form30(mask); }
for mask in 0..2 { form31(mask); }
for mask in 0..4 { form32(mask); }
for mask in 0..4 { form33(mask); }
for mask in 0..8 { form34(mask); }
for mask in 0..8 { form35(mask); }
for mask in 0..4 { form36(mask); }
for mask in 0..8 { form37(mask); }
for mask in 0..8 { form38(mask); }
for mask in 0..4 { form39(mask); }
for mask in 0..8 { form40(mask); }
for mask in 0..8 { form41(mask); }
for mask in 0..16 { form42(mask); }
for mask in 0..8 { form43(mask); }
for mask in 0..8 { form44(mask); }
for mask in 0..8 { form45(mask); }
for mask in 0..8 { form46(mask); }
for mask in 0..16 { form47(mask); }
for mask in 0..16 { form48(mask); }
for mask in 0..16 { form49(mask); }
for mask in 0..8 { form50(mask); }
for mask in 0..16 { form51(mask); }
for mask in 0..16 { form52(mask); }
for mask in 0..16 { form53(mask); }
for mask in 0..16 { form54(mask); }
for mask in 0..16 { form55(mask); }
for mask in 0..16 { form56(mask); }
for mask in 0..64 { form57(mask); }
for mask in 0..32 { form58(mask); }
for mask in 0..16 { form59(mask); }
for mask in 0..32 { form60(mask); }
for mask in 0..32 { form61(mask); }
for mask in 0..32 { form62(mask); }
for mask in 0..32 { form63(mask); }
for mask in 0..32 { form64(mask); }
for mask in 0..64 { form65(mask); }
for mask in 0..32 { form66(mask); }
for mask in 0..64 { form67(mask); }
for mask in 0..64 { form68(mask); }
for mask in 0..128 { form69(mask); }
for mask in 0..4 { form70(mask); }
for mask in 0..16 { form71(mask); }
for mask in 0..128 { form72(mask); }
for mask in 0..64 { form73(mask); }
for mask in 0..32 { form74(mask); }
for mask in 0..32 { form75(mask); }
for mask in 0..16 { form76(mask); }
for mask in 0..16 { form77(mask); }
for mask in 0..16 { form78(mask); }
for mask in 0..16 { form79(mask); }
for mask in 0..16 { form80(mask); }
for mask in 0..32 { form81(mask); }
for mask in 0..32 { form82(mask); }
for mask in 0..32 { form83(mask); }
for mask in 0..8 { form84(mask); }
for mask in 0..8 { form85(mask); }
for mask in 0..16 { form86(mask); }
for mask in 0..16 { form87(mask); }
for mask in 0..16 { form88(mask); }
for mask in 0..16 { form89(mask); }
for mask in 0..4 { form90(mask); }
for mask in 0..4 { form91(mask); }
for mask in 0..8 { form92(mask); }
for mask in 0..32 { form93(mask); }
for mask in 0..4 { form94(mask); }
for mask in 0..8 { form95(mask); }
for mask in 0..16 { form96(mask); }
for mask in 0..4 { form97(mask); }
for mask in 0..16 { form98(mask); }
for mask in 0..8 { form99(mask); }
for mask in 0..4 { form100(mask); }
for mask in 0..8 { form101(mask); }
for mask in 0..16 { form102(mask); }
for mask in 0..4 { form103(mask); }
for mask in 0..2 { form104(mask); }
for mask in 0..4 { form105(mask); }
for mask in 0..2 { form106(mask); }}
const fn constant(a:bool) -> bool { if a { true } else { false } }
fn binding(a: Option<bool>){ if let Some(_v) = a {} }
fn opaque(a:bool,b:bool){if matches!(a,true if b && a) {} }
#[cfg(test)] fn test_code(a:bool){if a {} }
