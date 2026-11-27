const { MongoClient } = require('mongodb');

const SOURCE_URI = 'mongodb+srv://blendersb:blenders97@moviedb.pwiexsp.mongodb.net';
const SOURCE_DB = 'bamundi_db';

const TARGET_URI = 'mongodb+srv://blendersb:blenders97@moviedb.pwiexsp.mongodb.net';
const TARGET_DB = 'trydb';

async function copyDatabase() {
    const srcClient = new MongoClient(SOURCE_URI);
    const dstClient = new MongoClient(TARGET_URI);

    try {
        await srcClient.connect();
        await dstClient.connect();

        const srcDb = srcClient.db(SOURCE_DB);
        const dstDb = dstClient.db(TARGET_DB);

        const collections = await srcDb.listCollections().toArray();

        for (const { name } of collections) {
            // Skip internal system collections if any
            if (name.startsWith('system.')) continue;

            const docs = await srcDb.collection(name).find({}).toArray();
            const dstCol = dstDb.collection(name);

            // Optional: clear destination collection first
            await dstCol.deleteMany({});

            if (docs.length > 0) {
                await dstCol.insertMany(docs, { ordered: false });
            }

            // Copy indexes (except default _id_)
            const indexes = await srcDb.collection(name).indexes();
            for (const idx of indexes) {
                if (idx.name === '_id_') continue;
                const { key, ...options } = idx;
                delete options.v;
                delete options.ns;
                await dstDb.collection(name).createIndex(key, options).catch(() => {});
            }

            console.log(`Copied "${name}" (${docs.length} documents)`);
        }

        console.log('Database migration complete.');
    } finally {
        await srcClient.close();
        await dstClient.close();
    }
}

copyDatabase().catch(console.error);