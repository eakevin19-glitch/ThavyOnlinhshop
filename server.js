
require("dotenv").config();
const express = require("express");
const session = require("express-session");
const PgSession = require("connect-pg-simple")(session);
const { Pool } = require("pg");
const bcrypt = require("bcryptjs");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const path = require("path");

const app = express();
const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.NODE_ENV === "production"
    ? { rejectUnauthorized: false }
    : false
});

app.set("trust proxy", 1);
app.use(helmet({contentSecurityPolicy:false}));
app.use(express.json({limit:"1mb"}));
app.use(express.urlencoded({extended:false}));

app.use(session({
  store: new PgSession({
    pool,
    tableName:"user_sessions",
    createTableIfMissing:true
  }),
  secret: process.env.SESSION_SECRET,
  resave:false,
  saveUninitialized:false,
  cookie:{
    httpOnly:true,
    secure:process.env.NODE_ENV==="production",
    sameSite:"lax",
    maxAge:28800000
  }
}));

app.use(express.static(path.join(__dirname,"public")));

async function initDB(){
  await pool.query(`
    CREATE TABLE IF NOT EXISTS admins(
      id SERIAL PRIMARY KEY,
      email TEXT UNIQUE NOT NULL,
      password_hash TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS products(
      id SERIAL PRIMARY KEY,
      name TEXT NOT NULL,
      description TEXT DEFAULT '',
      price NUMERIC(12,2) NOT NULL,
      image TEXT DEFAULT '',
      category TEXT DEFAULT 'General',
      stock INTEGER DEFAULT 0,
      active BOOLEAN DEFAULT TRUE,
      created_at TIMESTAMPTZ DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS orders(
      id BIGSERIAL PRIMARY KEY,
      customer_name TEXT NOT NULL,
      phone TEXT NOT NULL,
      address TEXT NOT NULL,
      note TEXT DEFAULT '',
      payment_method TEXT NOT NULL,
      payment_status TEXT DEFAULT 'Pending',
      status TEXT DEFAULT 'New',
      total NUMERIC(12,2) NOT NULL,
      items JSONB NOT NULL,
      created_at TIMESTAMPTZ DEFAULT NOW()
    );
  `);

  if(process.env.ADMIN_EMAIL && process.env.ADMIN_PASSWORD){
    const hash = await bcrypt.hash(
      process.env.ADMIN_PASSWORD,12
    );
    await pool.query(
      `INSERT INTO admins(email,password_hash)
       VALUES($1,$2) ON CONFLICT(email) DO NOTHING`,
      [process.env.ADMIN_EMAIL.toLowerCase(),hash]
    );
  }

  const count = await pool.query(
    "SELECT COUNT(*) FROM products"
  );

  if(Number(count.rows[0].count)===0){
    const samples=[
      ["Black T-Shirt",18,"Fashion",20],
      ["Premium Sneakers",45,"Fashion",12],
      ["Luxury Watch",69,"Accessories",8],
      ["Modern Backpack",35,"Accessories",15]
    ];
    for(const p of samples){
      await pool.query(
        `INSERT INTO products(name,price,category,stock)
         VALUES($1,$2,$3,$4)`,p
      );
    }
  }
}

function admin(req,res,next){
  if(!req.session.adminId)
    return res.status(401).json({error:"Unauthorized"});
  next();
}

app.get("/api/config",(req,res)=>{
  res.json({
    abaName:process.env.ABA_ACCOUNT_NAME||"",
    abaNumber:process.env.ABA_ACCOUNT_NUMBER||"",
    khqrImage:process.env.KHQR_IMAGE_URL||"",
    phone:process.env.SHOP_PHONE||"",
    telegram:process.env.SHOP_TELEGRAM||""
  });
});

app.get("/api/products",async(req,res)=>{
  try{
    const r=await pool.query(
      "SELECT * FROM products WHERE active=true ORDER BY id DESC"
    );
    res.json(r.rows);
  }catch(e){
    res.status(500).json({error:"Database error"});
  }
});

app.post("/api/admin/login",
  rateLimit({windowMs:900000,limit:10}),
  async(req,res)=>{
    const email=String(req.body.email||"").toLowerCase();
    const r=await pool.query(
      "SELECT * FROM admins WHERE email=$1",[email]
    );
    if(!r.rowCount ||
       !await bcrypt.compare(
         String(req.body.password||""),
         r.rows[0].password_hash
       )){
      return res.status(401).json({error:"Invalid login"});
    }
    req.session.adminId=r.rows[0].id;
    res.json({success:true});
});

app.get("/api/admin/me",admin,(req,res)=>{
  res.json({success:true});
});

app.post("/api/admin/logout",admin,(req,res)=>{
  req.session.destroy(()=>res.json({success:true}));
});

app.get("/api/admin/orders",admin,async(req,res)=>{
  const r=await pool.query(
    "SELECT * FROM orders ORDER BY created_at DESC"
  );
  res.json(r.rows);
});

app.patch("/api/admin/orders/:id",admin,async(req,res)=>{
  const {status,paymentStatus}=req.body;
  const statuses=[
    "New","Confirmed","Processing",
    "Shipped","Completed","Cancelled"
  ];
  if(!statuses.includes(status) ||
     !["Pending","Paid","Failed"].includes(paymentStatus)){
    return res.status(400).json({error:"Invalid status"});
  }
  await pool.query(
    `UPDATE orders SET status=$1,payment_status=$2
     WHERE id=$3`,
    [status,paymentStatus,req.params.id]
  );
  res.json({success:true});
});

app.post("/api/admin/products",admin,async(req,res)=>{
  const {name,description,price,image,category,stock}=req.body;
  if(!name || Number(price)<0 || !Number.isInteger(Number(stock)) || Number(stock)<0)
    return res.status(400).json({error:"Invalid product"});
  const r=await pool.query(
    `INSERT INTO products
     (name,description,price,image,category,stock)
     VALUES($1,$2,$3,$4,$5,$6) RETURNING *`,
    [name,description||"",price,image||"",category||"General",stock]
  );
  res.json(r.rows[0]);
});

app.put("/api/admin/products/:id",admin,async(req,res)=>{
  const {name,description,price,image,category,stock}=req.body;
  const r=await pool.query(
    `UPDATE products SET name=$1,description=$2,
     price=$3,image=$4,category=$5,stock=$6
     WHERE id=$7 RETURNING *`,
    [name,description||"",price,image||"",
     category||"General",stock,req.params.id]
  );
  res.json(r.rows[0]||{error:"Not found"});
});

app.delete("/api/admin/products/:id",admin,async(req,res)=>{
  await pool.query(
    "UPDATE products SET active=false WHERE id=$1",
    [req.params.id]
  );
  res.json({success:true});
});

app.post("/api/orders",async(req,res)=>{
  const {customerName,phone,address,note,paymentMethod,items}=req.body;
  if(!customerName||!phone||!address||
     !Array.isArray(items)||!items.length||
     !["ABA","KHQR","COD"].includes(paymentMethod)){
    return res.status(400).json({error:"Invalid order"});
  }

  const client=await pool.connect();
  try{
    await client.query("BEGIN");
    let total=0;
    const clean=[];

    for(const item of items){
      const qty=Math.max(1,Math.min(99,Math.floor(Number(item.qty)||1)));
      const r=await client.query(
        "SELECT * FROM products WHERE id=$1 AND active=true FOR UPDATE",
        [Number(item.id)]
      );
      if(!r.rowCount || r.rows[0].stock<qty)
        throw Error("Product unavailable or insufficient stock");

      const p=r.rows[0];
      total+=Number(p.price)*qty;
      clean.push({
        id:p.id,name:p.name,
        price:Number(p.price),qty
      });

      await client.query(
        "UPDATE products SET stock=stock-$1 WHERE id=$2",
        [qty,p.id]
      );
    }

    const result=await client.query(
      `INSERT INTO orders
       (customer_name,phone,address,note,payment_method,total,items)
       VALUES($1,$2,$3,$4,$5,$6,$7) RETURNING id`,
      [customerName,phone,address,note||"",
       paymentMethod,total,JSON.stringify(clean)]
    );

    await client.query("COMMIT");
    res.status(201).json({
      success:true,orderId:result.rows[0].id,total
    });
  }catch(e){
    await client.query("ROLLBACK");
    res.status(400).json({error:e.message});
  }finally{
    client.release();
  }
});

app.get("*",(req,res)=>{
  res.sendFile(path.join(__dirname,"public","index.html"));
});

initDB().then(()=>{
  app.listen(process.env.PORT||3000,()=>{
    console.log("THAVY ONLINE SHOP READY");
  });
}).catch(e=>{
  console.error(e);
  process.exit(1);
});

